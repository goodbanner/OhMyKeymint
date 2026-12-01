//! Process-scoped local SOTER identities and native HAL compatibility.
pub mod blob;
pub mod bridge;
pub mod dispatch;
pub mod error;
pub mod ffi;
pub mod hal;
pub mod identities;
pub mod parcel;
pub mod platform;
pub mod remote;
pub mod service;
pub mod state;

pub use error::{
    SOTER_ERR_BAD_VALUE, SOTER_ERR_NO_KEY, SOTER_ERR_NO_SESSION, SOTER_ERR_TA_UNAVAILABLE, SOTER_OK,
};
pub use state::TaState;

#[cfg(test)]
mod tests;
