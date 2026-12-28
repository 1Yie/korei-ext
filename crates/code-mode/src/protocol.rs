use crate::{
    types::check_bytes, BridgeOperation, CodeModeError, CodeModeRequest, ConsoleEntry, ErrorKind,
    NativeRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufRead, Write};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Wire contract required by the Host and its paired native-capable worker.
pub const PROTOCOL_VERSION: u8 = 2;
pub(crate) const SCRIPT_VERSION: u8 = 3;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    List { cursor: Value },
    Describe { name: String },
    Call { name: String, args: Value },
    Native { request: NativeRequest },
}

impl Operation {
    pub fn kind(&self) -> BridgeOperation {
        match self {
            Self::List { .. } => BridgeOperation::List,
            Self::Describe { .. } => BridgeOperation::Describe,
            Self::Call { .. } => BridgeOperation::Call,
            Self::Native { request } => match request {
                NativeRequest::ReadDir { .. } => BridgeOperation::FsReadDir,
                NativeRequest::ReadText { .. } => BridgeOperation::FsReadText,
                NativeRequest::WriteText { .. } => BridgeOperation::FsWriteText,
                NativeRequest::Run { .. } => BridgeOperation::ProcessRun,
            },
        }
    }

    pub fn summary(&self) -> (&'static str, Option<String>) {
        match self {
            Self::List { .. } => ("list", None),
            Self::Describe { name } => ("describe", Some(name.clone())),
            Self::Call { name, .. } => ("call", Some(name.clone())),
            Self::Native { request } => (request.name(), None),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolRequest {
    pub id: u64,
    pub operation: Operation,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ParentFrame {
    Start {
        version: u8,
        request: CodeModeRequest,
    },
    Result {
        id: u64,
        result: Result<Value, CodeModeError>,
    },
    ResultPart {
        id: u64,
        offset: usize,
        data: String,
        last: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WorkerFrame {
    Ready {
        version: u8,
    },
    Request {
        request: ToolRequest,
    },
    Waiting,
    Console {
        entry: ConsoleEntry,
    },
    Finish {
        result: Result<Value, CodeModeError>,
    },
}

pub(crate) fn bounded_json(
    value: &impl Serialize,
    limit: usize,
    label: &str,
) -> Result<(), CodeModeError> {
    struct ByteCount(usize);
    impl Write for ByteCount {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("JSON byte count overflow"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, value).map_err(|error| protocol(error.to_string()))?;
    check_bytes(label, count.0, limit)
}

pub(crate) fn protocol(message: impl Into<String>) -> CodeModeError {
    CodeModeError::new(ErrorKind::Protocol, message)
}

pub(crate) fn encode<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, CodeModeError> {
    let mut bytes = serde_json::to_vec(value).map_err(|e| protocol(e.to_string()))?;
    check_bytes("frame", bytes.len(), limit)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn write_frame<T: Serialize>(
    output: &mut impl Write,
    value: &T,
    limit: usize,
) -> Result<(), CodeModeError> {
    output
        .write_all(&encode(value, limit)?)
        .map_err(|e| protocol(e.to_string()))?;
    output.flush().map_err(|e| protocol(e.to_string()))
}

pub(crate) async fn write_async<T: Serialize>(
    output: &mut (impl AsyncWrite + Unpin),
    value: &T,
    limit: usize,
) -> Result<(), CodeModeError> {
    output
        .write_all(&encode(value, limit)?)
        .await
        .map_err(|e| protocol(e.to_string()))?;
    output.flush().await.map_err(|e| protocol(e.to_string()))
}

/// Script workers grant one read for a complete result. Parts never interleave.
pub(crate) async fn write_script_result(
    output: &mut (impl AsyncWrite + Unpin),
    frame: &ParentFrame,
    limit: usize,
) -> Result<(), CodeModeError> {
    let ParentFrame::Result {
        id,
        result: Ok(value),
    } = frame
    else {
        return write_async(output, frame, limit).await;
    };
    let encoded = serde_json::to_string(value).map_err(|e| protocol(e.to_string()))?;
    if encoded.len() + 128 <= limit {
        return write_async(output, frame, limit).await;
    }
    // Encoded JSON has no raw control bytes. Escaping it again costs at most 2x.
    let mut offset = 0;
    while offset < encoded.len() {
        let mut end = (offset + (limit - 128) / 2).min(encoded.len());
        while !encoded.is_char_boundary(end) {
            end -= 1;
        }
        let part = ParentFrame::ResultPart {
            id: *id,
            offset,
            data: encoded[offset..end].into(),
            last: end == encoded.len(),
        };
        write_async(output, &part, limit).await?;
        offset = end;
    }
    Ok(())
}

pub(crate) fn read_script_result(
    input: &mut impl BufRead,
    frame_limit: usize,
    result_limit: usize,
) -> Result<ParentFrame, CodeModeError> {
    let mut bytes = String::new();
    let mut current = None;
    loop {
        match read_frame(input, frame_limit)? {
            ParentFrame::ResultPart {
                id,
                offset,
                data,
                last,
            } => {
                if data.is_empty() || offset != bytes.len() || *current.get_or_insert(id) != id {
                    return Err(protocol("invalid tool result part"));
                }
                check_bytes(
                    "tool result",
                    offset.saturating_add(data.len()),
                    result_limit,
                )?;
                bytes.push_str(&data);
                if last {
                    return Ok(ParentFrame::Result {
                        id,
                        result: Ok(
                            serde_json::from_str(&bytes).map_err(|e| protocol(e.to_string()))?
                        ),
                    });
                }
            }
            frame if current.is_none() => return Ok(frame),
            _ => return Err(protocol("incomplete tool result")),
        }
    }
}

pub(crate) fn read_frame<T: for<'de> Deserialize<'de>>(
    input: &mut impl BufRead,
    limit: usize,
) -> Result<T, CodeModeError> {
    let mut bytes = Vec::new();
    loop {
        let data = input.fill_buf().map_err(|e| protocol(e.to_string()))?;
        if data.is_empty() {
            return Err(protocol("unexpected EOF"));
        }
        let len = data
            .iter()
            .position(|b| *b == b'\n')
            .map(|n| n + 1)
            .unwrap_or(data.len());
        check_bytes(
            "frame",
            bytes.len() + len - usize::from(data[len - 1] == b'\n'),
            limit,
        )?;
        bytes.extend_from_slice(&data[..len]);
        input.consume(len);
        if bytes.last() == Some(&b'\n') {
            return serde_json::from_slice(&bytes).map_err(|e| protocol(e.to_string()));
        }
    }
}

// `bytes` survives cancellation by select!, including a partially read frame.
pub(crate) async fn read_async<T: for<'de> Deserialize<'de>>(
    input: &mut (impl AsyncBufRead + Unpin),
    bytes: &mut Vec<u8>,
    limit: usize,
) -> Result<T, CodeModeError> {
    loop {
        let data = input
            .fill_buf()
            .await
            .map_err(|e| protocol(e.to_string()))?;
        if data.is_empty() {
            return Err(protocol("unexpected EOF"));
        }
        let len = data
            .iter()
            .position(|b| *b == b'\n')
            .map(|n| n + 1)
            .unwrap_or(data.len());
        check_bytes(
            "frame",
            bytes.len() + len - usize::from(data[len - 1] == b'\n'),
            limit,
        )?;
        bytes.extend_from_slice(&data[..len]);
        input.consume(len);
        if bytes.last() == Some(&b'\n') {
            let result = serde_json::from_slice(bytes).map_err(|e| protocol(e.to_string()));
            bytes.clear();
            return result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_reassembly_rejects_missing_interleaved_and_oversized_parts() {
        let part = |id, offset, data: &str, last| ParentFrame::ResultPart {
            id,
            offset,
            data: data.into(),
            last,
        };
        let check = |parts: &[ParentFrame], kind| {
            let mut wire = Vec::new();
            for part in parts {
                write_frame(&mut wire, part, 4096).unwrap();
            }
            let error = read_script_result(&mut &wire[..], 4096, 4).unwrap_err();
            assert_eq!(error.kind, kind, "{error:?}");
        };
        check(&[part(1, 0, "nu", false)], ErrorKind::Protocol);
        check(
            &[part(1, 0, "nu", false), part(2, 2, "ll", true)],
            ErrorKind::Protocol,
        );
        check(
            &[part(1, 0, "nu", false), part(1, 1, "ll", true)],
            ErrorKind::Protocol,
        );
        check(&[part(1, 0, "n", true)], ErrorKind::Protocol);
        check(
            &[part(1, 0, "nu", false), part(1, 2, "lll", true)],
            ErrorKind::Limit,
        );
    }
}
