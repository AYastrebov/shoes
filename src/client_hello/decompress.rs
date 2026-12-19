//! Certificate decompression for the algorithms profiles offer.

use std::io::Read;

use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertDecompressor, DecompressionFailed};

#[derive(Debug)]
pub(super) struct Brotli;

impl CertDecompressor for Brotli {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let mut input = input;
        {
            let mut reader = brotli_decompressor::Decompressor::new(&mut input, 4096);
            reader.read_exact(output).map_err(|_| DecompressionFailed)?;
            // rustls sizes `output` to the declared length, which must be exact.
            if reader.read(&mut [0]).map_err(|_| DecompressionFailed)? != 0 {
                return Err(DecompressionFailed);
            }
        }
        Ok(())
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}
