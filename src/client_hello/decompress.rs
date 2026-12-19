//! Certificate decompression for the algorithms profiles offer.

use std::io::Read;

use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertDecompressor, DecompressionFailed};

/// The window RFC 8878 recommends decoders to support.
const MAX_ZSTD_WINDOW: u64 = 8 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Zlib;

#[derive(Debug)]
pub(super) struct Brotli;

#[derive(Debug)]
pub(super) struct Zstd;

/// rustls sizes `output` to the declared length, which must be exact.
fn fill(mut reader: impl Read, output: &mut [u8]) -> Result<(), DecompressionFailed> {
    reader.read_exact(output).map_err(|_| DecompressionFailed)?;
    match reader.read(&mut [0]) {
        Ok(0) => Ok(()),
        _ => Err(DecompressionFailed),
    }
}

impl CertDecompressor for Zlib {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        fill(flate2::read::ZlibDecoder::new(input), output)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zlib
    }
}

impl CertDecompressor for Brotli {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        fill(brotli_decompressor::Decompressor::new(input, 4096), output)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

impl CertDecompressor for Zstd {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let decoder =
            ruzstd::decoding::StreamingDecoder::new_with_max_window_size(input, MAX_ZSTD_WINDOW)
                .map_err(|_| DecompressionFailed)?;
        fill(decoder, output)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}
