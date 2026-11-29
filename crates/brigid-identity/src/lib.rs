#![forbid(unsafe_code)]

pub mod attributes;
pub mod error;
pub mod profile;
pub mod recovery;
pub mod root_id;
pub mod username;
pub mod vsid;

pub use attributes::{Attribute, Attributes, Need, Scope, validate_attributes};
pub use error::{Error, Result};
pub use profile::{
    COLORS, default_color, validate_color, validate_description, validate_logo, validate_name,
};
pub use recovery::{CodeError, RecoveryCode};
pub use root_id::RootId;
pub use username::generate_username;
pub use vsid::{Vsid, identity_vsid, projection_psid};
