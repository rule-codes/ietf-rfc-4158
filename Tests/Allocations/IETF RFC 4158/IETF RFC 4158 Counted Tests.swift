#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_4158
    import ISO_8824_1
    import ISO_8825_1
    import Testing

    extension Allocations {
        static func time(_ year: Int) throws -> IETF.RFC.`5280`.Time {
            try IETF.RFC.`5280`.Time(
                ISO.`8824`.`1`.GeneralizedTime(year: year, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
            )
        }

        static func anchor(_ text: String) throws -> IETF.RFC.`5280`.TrustAnchor {
            .init(
                name: IETF.RFC.`5280`.Name([
                    .init([.init(type: [2, 5, 4, 3], value: try .init(erasing: ISO.`8824`.`1`.UTF8String(text)))])
                ]),
                subjectPublicKeyInfo: .init(
                    algorithm: .init(algorithm: [1, 3, 101, 112]),
                    subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ArraySlice(text.utf8))
                )
            )
        }

        static func certificate(_ subject: String, by issuer: String, from year: Int) throws -> IETF.RFC.`5280`.Certificate {
            let algorithm = IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 3, 101, 112])
            let owner = try anchor(subject)
            return try IETF.RFC.`5280`.Certificate(
                tbsCertificate: .init(
                    version: .v3,
                    serialNumber: .init(UInt64(1)),
                    signature: algorithm,
                    issuer: try anchor(issuer).name,
                    validity: .init(notBefore: try time(year), notAfter: try time(2040)),
                    subject: owner.name,
                    subjectPublicKeyInfo: owner.subjectPublicKeyInfo,
                    extensions: [try IETF.RFC.`5280`.BasicConstraints(isCA: true).makeExtension()]
                ),
                signatureAlgorithm: algorithm,
                signatureValue: ISO.`8824`.`1`.BitString(bytes: ArraySlice(issuer.utf8))
            )
        }

        @Test
        func `Builder.route(to:at:verifyingList:verifying:accepting:) ranks two issuers and takes the newest`() throws {
            let leaf = try Self.certificate("leaf", by: "Issuer", from: 2020)
            let builder = IETF.RFC.`4158`.Builder(
                anchors: [try Self.anchor("Root")],
                intermediates: [
                    try Self.certificate("Issuer", by: "Root", from: 2020),
                    try Self.certificate("Issuer", by: "Root", from: 2021),
                ]
            )
            let time = try Self.time(2026)
            Self.record("IETF.RFC.`4158`.Builder.route(to:at:verifyingList:verifying:accepting:)", expected: 35) {
                do throws(IETF.RFC.`4158`.Error) {
                    Benchmark.consume(try builder.route(to: leaf, at: time, verifying: { $0.signatureValue == $1.subjectPublicKey }))
                } catch {}
            }
        }
    }
#endif
