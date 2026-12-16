#![doc = include_str!("../README.md")]

mod allocator;
mod host;
mod process;
mod protocol;
mod types;
mod vm;

pub use host::{execute, execute_script, SchemaBudget, ToolBridge};
pub use process::{ProcessEndpoint, WorkerProcess};
pub use protocol::PROTOCOL_VERSION;
pub use types::*;
pub use vm::{tools_only_worker_main, worker_main};
