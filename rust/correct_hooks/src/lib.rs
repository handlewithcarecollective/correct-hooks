#[cfg(all(feature = "unsupported-algorithms", not(correct_hooks_unsupported)))]
compile_error!(
  "The `unsupported-algorithms feature enables signature algorithms that are not currently supported by
  Correct Hooks. This feature is only present to internally test algorithms that may be supported in 
  the future, and it should never be used in production. Using this feature for signing in production,
  will result in spontaneous signature verification failures when this feature or related elements are 
  removed, even if the webhook producer continues to use a version of Correct Hooks that has this feature."
);

pub mod v1;
pub mod v2;
pub mod v3;

pub use v3::*;
