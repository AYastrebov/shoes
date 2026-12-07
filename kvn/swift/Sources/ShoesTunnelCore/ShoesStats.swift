import Foundation

/// The session's traffic, decoded from the JSON `shoes_get_stats` returns.
///
/// These are the totals the traffic callback also delivers, measured at the
/// TUN device. Unknown keys are ignored: later releases may add them.
public struct ShoesStats: Codable, Sendable, Equatable {
    public let uploadBytes: UInt64
    public let downloadBytes: UInt64

    public init(uploadBytes: UInt64, downloadBytes: UInt64) {
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
    }

    /// Decode the document as `shoes_get_stats` produces it.
    public static func decode(_ json: String) throws -> ShoesStats {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(ShoesStats.self, from: Data(json.utf8))
    }
}
