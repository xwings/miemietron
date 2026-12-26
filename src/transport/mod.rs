// Transport layer - shared infrastructure for protocol adapters.

#[cfg(target_os = "linux")]
mod egress;
pub mod fingerprint;
pub mod grpc;
pub mod h2_transport;
pub mod http;
pub mod reality;
pub mod stack;
pub mod tcp;
pub mod tls;
pub mod ws;
pub mod x25519mlkem768;
pub mod xhttp;
