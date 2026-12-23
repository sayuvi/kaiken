mod entropy;
mod strings;

pub use entropy::entropy;
pub use strings::strings;

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(haystack, needle).is_some()
}
