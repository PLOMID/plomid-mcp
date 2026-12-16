//
// © 2026 PLOMID Technologies INDIA
//
// Limited STDIO reader tests: per-line framing and oversized message rejection.

use super::LimitedLineReader;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

#[tokio::test]
async fn bounds_each_line_and_allows_multiple_valid_messages() {
    let input = BufReader::new(LimitedLineReader::new(&b"1234\n12\n"[..], 4));
    let mut lines = input.lines();
    assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("1234"));
    assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("12"));
}

#[tokio::test]
async fn rejects_a_line_over_the_configured_limit() {
    let mut input = LimitedLineReader::new(&b"12345\n"[..], 4);
    let mut output = Vec::new();
    let error = input.read_to_end(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn counts_maximum_line_length_across_chunks() {
    let input = LimitedLineReader::new(&b"abcd\nefgh\n"[..], 4);
    let mut lines = BufReader::new(input).lines();
    assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("abcd"));
    assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("efgh"));
}
