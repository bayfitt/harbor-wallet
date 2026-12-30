//! Harbor Android host. Wallet logic and rendering are Rust. The small Android
//! bridge is limited to OS facilities such as input, jobs and file intents.
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(any(target_os = "android", feature = "android-check"))]
mod android;
mod cost;
mod fiat_view;
mod friends;
mod mesh;
mod model;
mod optical;
mod options;
mod pages;
mod password;
mod peer_data;
mod personal_route;
mod private;
mod send;
mod shared;
mod towers;
mod workbench;
pub use model::{Controller, Effect};

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod message_flow_tests;
