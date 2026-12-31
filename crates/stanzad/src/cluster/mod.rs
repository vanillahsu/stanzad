//! Inter-node cluster coordination utilities (session/presence remain strictly local).

pub mod rpc;

pub use rpc::{
    ClusterForwarder, ForwardFrame, MAX_RPC_FRAME_BYTES, RPC_QUEUE_CAPACITY, RpcError,
    build_mtls_client_config, build_mtls_server_config, spawn_rpc_server,
};
