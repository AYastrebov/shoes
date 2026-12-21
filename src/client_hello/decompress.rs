//! Certificate decompression for the algorithms profiles offer.

use std::cell::Cell;
use std::io::Read;
use std::rc::Rc;

use brotli_decompressor::{
    Allocator, BrotliDecompressStream, BrotliResult, BrotliState, SliceWrapper, StandardAlloc,
};
use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertDecompressor, DecompressionFailed};

/// What one brotli decoder may hold. Certificate chains need about 20 KB. The most any
/// 64 KB message, the longest rustls accepts, took from the reference encoder was 420 KB.
const BROTLI_MEMORY: usize = 512 * 1024;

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
        let budget = Budget(Rc::new(Cell::new(BROTLI_MEMORY)));
        let mut state = BrotliState::new_strict(budget.clone(), budget.clone(), budget);
        let (mut available_in, mut available_out) = (input.len(), output.len());
        let (mut read, mut written, mut total) = (0, 0, 0);
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut read,
            input,
            &mut available_out,
            &mut written,
            output,
            &mut total,
            &mut state,
        );
        match (result, available_out) {
            (BrotliResult::ResultSuccess, 0) => Ok(()),
            _ => Err(DecompressionFailed),
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

/// Bytes a brotli decoder may still allocate. It treats an empty block as a failed
/// allocation and gives up.
#[derive(Clone)]
struct Budget(Rc<Cell<usize>>);

impl<T> Allocator<T> for Budget
where
    StandardAlloc: Allocator<T>,
{
    type AllocatedMemory = <StandardAlloc as Allocator<T>>::AllocatedMemory;

    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        let left = len
            .checked_mul(size_of::<T>())
            .and_then(|bytes| self.0.get().checked_sub(bytes));
        match left {
            Some(left) => {
                self.0.set(left);
                StandardAlloc::default().alloc_cell(len)
            }
            None => Default::default(),
        }
    }

    fn free_cell(&mut self, block: Self::AllocatedMemory) {
        self.0.set(self.0.get() + size_of_val(block.slice()));
    }
}

/// The largest zstd block, and more than rustls accepts for a certificate.
const ZSTD_WINDOW: u64 = 128 * 1024;

impl CertDecompressor for Zstd {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let (header, rest) = input.split_first_chunk::<6>().ok_or(DecompressionFailed)?;
        let mut header = *header;
        // The decoder keeps a whole window before it returns anything, and servers that
        // stream declare 2 MB or more whatever they send. A window larger than the
        // output changes nothing else, so shrink it. Without the single-segment flag,
        // the byte after the magic number and the frame descriptor declares it.
        if header[4] & 0x20 == 0 {
            // Exponent over 1 KB, then a three-bit mantissa.
            header[5] = header[5].min(7 << 3);
        }
        let decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            header.as_slice().chain(rest),
            ZSTD_WINDOW,
        )
        .map_err(|_| DecompressionFailed)?;
        fill(decoder, output)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}
