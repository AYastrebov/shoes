import Testing

@testable import ShoesTunnelCore

/// The document `shoes_get_stats` returns, as described on that function in
/// include/shoes.h. Later releases may add keys, and a host must ignore ones
/// it does not know.
@Suite struct ShoesStatsTests {
    @Test func decodesTheDocumentedShape() throws {
        let stats = try ShoesStats.decode(#"{"upload_bytes":10,"download_bytes":20}"#)
        #expect(stats == ShoesStats(uploadBytes: 10, downloadBytes: 20))
    }

    @Test func ignoresKeysItDoesNotKnow() throws {
        let stats = try ShoesStats.decode(
            #"{"upload_bytes":1,"download_bytes":2,"uptime_seconds":12}"#)
        #expect(stats == ShoesStats(uploadBytes: 1, downloadBytes: 2))
    }

    @Test func refusesAMalformedDocument() {
        #expect(throws: (any Error).self) {
            try ShoesStats.decode("{\"upload_bytes\":")
        }
    }
}
