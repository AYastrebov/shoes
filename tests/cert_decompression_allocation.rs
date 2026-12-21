//! Memory a compressed certificate can claim before the server is authenticated.

use rustls::compress::CertDecompressor;
use shoes_test_support::measure::CountingAllocator;

#[path = "../src/client_hello/decompress.rs"]
mod decompress;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator::new();

/// The longest certificate message rustls accepts.
const LONGEST: usize = 64 * 1024;

/// Two self-signed certificates.
const CERTIFICATES: &[u8] = include_bytes!("../src/client_hello/testdata/certificates.der");
/// Made by the reference encoder with its default 4 MB window, as TLS servers do.
const BROTLI: &[u8] = include_bytes!("../src/client_hello/testdata/certificates.br");
/// Made by zstd's streaming interface at level 19, which declares an 8 MB window.
const ZSTD: &[u8] = include_bytes!("../src/client_hello/testdata/certificates.zst");

fn decompress(
    decompressor: &dyn CertDecompressor,
    input: &[u8],
    len: usize,
) -> (Option<Vec<u8>>, usize) {
    let mut output = vec![0; len];
    let before = ALLOCATOR.snapshot().live_bytes;
    ALLOCATOR.reset_peak();
    let result = decompressor.decompress(input, &mut output);
    let peak = ALLOCATOR.snapshot().peak_bytes - before;
    (result.is_ok().then_some(output), peak)
}

fn zstd_block(last: bool, kind: u32, size: u32, content: &[u8]) -> Vec<u8> {
    let header = u32::from(last) | kind << 1 | size << 3;
    [&header.to_le_bytes()[..3], content].concat()
}

// One test per executable, so that nothing else allocates while it measures.
#[test]
fn a_compressed_certificate_cannot_claim_much_memory() {
    // Servers declare windows far larger than a certificate. They must keep working.
    for (decompressor, input) in [
        (&decompress::Brotli as &dyn CertDecompressor, BROTLI),
        (&decompress::Zstd, ZSTD),
    ] {
        let (output, peak) = decompress(decompressor, input, CERTIFICATES.len());
        assert_eq!(output.as_deref(), Some(CERTIFICATES));
        assert!(peak < 32 * 1024, "{:?}: {peak}", decompressor.algorithm());
    }

    // A 16 MB window and an uncompressed meta-block of 16 MB.
    let header: u32 = 15 | 2 << 5 | 0xff_ffff << 7 | 1 << 31;
    let brotli = [&header.to_le_bytes()[..], &[0; 48]].concat();
    let (output, peak) = decompress(&decompress::Brotli, &brotli, LONGEST);
    assert_eq!(output, None);
    assert!(peak <= 512 * 1024, "brotli: {peak}");

    // An 8 MB window, filled by blocks that repeat one byte 128 KB times.
    let frame = b"\x28\xb5\x2f\xfd\x00\x68";
    let run = zstd_block(false, 1, 128 * 1024, b"A");
    let window = [&frame[..], &run.repeat(100)].concat();
    // Blocks of 1 MB of repeated literals.
    let literals = zstd_block(false, 2, 5, b"\xfd\xff\xffA\0");
    let literals = [&frame[..], &literals.repeat(16)].concat();
    for zstd in [window, literals] {
        let (output, peak) = decompress(&decompress::Zstd, &zstd, LONGEST);
        assert_eq!(output, None);
        assert!(peak <= 3 * 1024 * 1024, "zstd: {peak}");
    }

    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut zlib, &vec![0; 16 * 1024 * 1024]).unwrap();
    let (output, peak) = decompress(&decompress::Zlib, &zlib.finish().unwrap(), LONGEST);
    assert_eq!(output, None);
    assert!(peak <= 128 * 1024, "zlib: {peak}");
}
