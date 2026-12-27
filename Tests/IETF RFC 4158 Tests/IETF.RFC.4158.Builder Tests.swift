import IETF_RFC_4158
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite struct `IETF.RFC.4158.Builder Tests` {
    typealias Builder = IETF.RFC.`4158`.Builder
    typealias Certificate = IETF.RFC.`5280`.Certificate

    static func time(_ year: Int) throws -> IETF.RFC.`5280`.Time {
        try IETF.RFC.`5280`.Time(
            ISO.`8824`.`1`.GeneralizedTime(year: year, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
        )
    }

    static func name(_ text: String) throws -> IETF.RFC.`5280`.Name {
        IETF.RFC.`5280`.Name([
            .init([.init(type: [2, 5, 4, 3], value: try .init(erasing: ISO.`8824`.`1`.UTF8String(text)))])
        ])
    }

    static func key(_ text: String) throws -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        .init(algorithm: .init(algorithm: [1, 3, 101, 112]), subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ArraySlice(text.utf8)))
    }

    static func certificate(
        _ subject: String,
        key: String? = nil,
        by issuer: String,
        signedWith signer: String? = nil,
        years: ClosedRange<Int> = 2020...2040,
        isAuthority: Bool = true,
        identifiers: (own: String?, issuer: String?) = (nil, nil),
        policies: [ISO.`8824`.`1`.ObjectIdentifier] = [],
        others: [IETF.RFC.`5280`.Extension] = []
    ) throws -> Certificate {
        var extensions = [try IETF.RFC.`5280`.BasicConstraints(isCA: isAuthority).makeExtension()]
        if let own = identifiers.own {
            let value = IETF.RFC.`5280`.SubjectKeyIdentifier(keyIdentifier: .init(contentBytes: ArraySlice(own.utf8)))
            extensions.append(try value.makeExtension())
        }
        if let issuer = identifiers.issuer {
            let value = IETF.RFC.`5280`.AuthorityKeyIdentifier(keyIdentifier: .init(contentBytes: ArraySlice(issuer.utf8)))
            extensions.append(try value.makeExtension())
        }
        if !policies.isEmpty {
            let information = policies.map { IETF.RFC.`5280`.PolicyInformation(policyIdentifier: $0) }
            extensions.append(try IETF.RFC.`5280`.CertificatePolicies(information).makeExtension())
        }
        let algorithm = IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 3, 101, 112])
        return try Certificate(
            tbsCertificate: .init(
                version: .v3,
                serialNumber: .init(UInt64(1)),
                signature: algorithm,
                issuer: try name(issuer),
                validity: .init(notBefore: try time(years.lowerBound), notAfter: try time(years.upperBound)),
                subject: try name(subject),
                subjectPublicKeyInfo: try Self.key(key ?? subject),
                extensions: extensions + others
            ),
            signatureAlgorithm: algorithm,
            signatureValue: ISO.`8824`.`1`.BitString(bytes: ArraySlice((signer ?? issuer).utf8))
        )
    }

    static func anchor(_ text: String) throws -> IETF.RFC.`5280`.TrustAnchor {
        .init(name: try name(text), subjectPublicKeyInfo: try key(text))
    }

    static func verify(_ certificate: Certificate, _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool {
        certificate.signatureValue == key.subjectPublicKey
    }

    static func leaf(by issuer: String, signedWith signer: String? = nil, issuerKey: String? = nil) throws -> Certificate {
        try certificate("leaf", by: issuer, signedWith: signer, isAuthority: false, identifiers: (nil, issuerKey))
    }

    static func route(_ builder: Builder, to certificate: Certificate) throws -> [Certificate] {
        try builder.route(to: certificate, at: time(2026), verifying: verify).path.certificates
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `certificates out of order with superfluous ones between them give the path from its anchor`() throws {
        let leaf = try Self.leaf(by: "C")
        let (a, b, c) = (
            try Self.certificate("A", by: "Root"), try Self.certificate("B", by: "A"), try Self.certificate("C", by: "B")
        )
        let other = try Self.certificate("Other", by: "Root")
        let root = try Self.certificate("Root", by: "Root")
        let builder = Builder(anchors: [try Self.anchor("Elsewhere"), try Self.anchor("Root")], intermediates: [root, c, other, a, a, b])

        let route = try builder.route(to: leaf, at: Self.time(2026), verifying: Self.verify)
        #expect(route.path.certificates == [a, b, c, leaf])
        #expect(route.anchor == (try Self.anchor("Root")))
        #expect(throws: Never.self) {
            try route.path.validate(from: route.anchor, at: Self.time(2026), verifying: Self.verify)
        }
    }

    @Test func `a certificate its anchor issued needs no intermediate`() throws {
        let leaf = try Self.leaf(by: "Root")
        #expect(try Self.route(Builder(anchors: [Self.anchor("Root")]), to: leaf) == [leaf])
    }

    @Test func `of two issuers with one name the search goes back to the one that leads to an anchor`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let astray = try Self.certificate("Issuer", by: "Unknown")
        let good = try Self.certificate("Issuer", by: "Root")

        for intermediates in [[astray, good], [good, astray]] {
            #expect(try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: intermediates), to: leaf) == [good, leaf])
        }
    }

    @Test func `of two issuers with one name the one with the right key or still valid is found`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let good = try Self.certificate("Issuer", by: "Root")
        let wrong = try Self.certificate("Issuer", key: "Wrong", by: "Root")
        let lapsed = try Self.certificate("Issuer", by: "Root", years: 2010...2015)

        for bad in [wrong, lapsed] {
            #expect(try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: [bad, good]), to: leaf) == [good, leaf])
        }
    }

    @Test func `an issuer is found under a name that differs in case and spaces`() throws {
        let leaf = try Self.leaf(by: "Mid CA")
        let middle = try Self.certificate("MID  ca", key: "Mid CA", by: "ROOT", signedWith: "Root")
        let builder = Builder(anchors: [try Self.anchor("Root")], intermediates: [middle])
        #expect(try Self.route(builder, to: leaf) == [middle, leaf])
    }

    @Test func `two anchors of one name are both tried`() throws {
        let leaf = try Self.leaf(by: "Root")
        let old = IETF.RFC.`5280`.TrustAnchor(name: try Self.name("Root"), subjectPublicKeyInfo: try Self.key("Old"))
        #expect(try Self.route(Builder(anchors: [old, Self.anchor("Root")]), to: leaf) == [leaf])
    }

    @Test func `a cross signed authority leads to the anchor that is trusted`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let issuer = try Self.certificate("Issuer", by: "New")
        let own = try Self.certificate("New", by: "New")
        let crossed = try Self.certificate("New", by: "Old")

        let old = Builder(anchors: [try Self.anchor("Old")], intermediates: [own, issuer, crossed])
        #expect(try Self.route(old, to: leaf) == [crossed, issuer, leaf])
        let new = Builder(anchors: [try Self.anchor("Old"), try Self.anchor("New")], intermediates: [own, issuer, crossed])
        #expect(try Self.route(new, to: leaf) == [issuer, leaf])
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    static func tried(_ intermediates: [Certificate], leaf: Certificate) throws -> [Certificate] {
        var tried: [Certificate] = []
        let builder = Builder(anchors: [try anchor("Root")], intermediates: intermediates)
        #expect(throws: IETF.RFC.`4158`.Error.self) {
            try builder.route(to: leaf, at: time(2026)) { certificate, _ in
                tried.append(certificate)
                return false
            }
        }
        return tried
    }

    @Test func `issuers are tried by key identifier then by validity then the newest first`() throws {
        let leaf = try Self.leaf(by: "Issuer", issuerKey: "wanted")
        let other = try Self.certificate("Issuer", key: "1", by: "Root", identifiers: ("other", nil))
        let silent = try Self.certificate("Issuer", key: "2", by: "Root")
        let lapsed = try Self.certificate("Issuer", key: "3", by: "Root", years: 2010...2015, identifiers: ("wanted", nil))
        let older = try Self.certificate("Issuer", key: "4", by: "Root", years: 2021...2040, identifiers: ("wanted", nil))
        let newest = try Self.certificate("Issuer", key: "5", by: "Root", years: 2025...2030, identifiers: ("wanted", nil))
        let expected = [newest, older, lapsed, silent, other]

        #expect(try Self.tried([other, silent, lapsed, older, newest], leaf: leaf) == expected)
        #expect(try Self.tried(expected, leaf: leaf) == expected)
    }

    @Test func `a loop of two authorities ends without a path`() throws {
        let leaf = try Self.leaf(by: "A")
        let intermediates = [try Self.certificate("A", by: "B"), try Self.certificate("B", by: "A")]
        #expect(throws: IETF.RFC.`4158`.Error.issuer) {
            try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: intermediates), to: leaf)
        }
    }

    @Test func `one name and key stands once in a path but a new key of the name may follow`() throws {
        let leaf = try Self.leaf(by: "A", signedWith: "old")
        let renewed = try Self.certificate("A", key: "old", by: "A", signedWith: "new")
        let first = try Self.certificate("A", key: "new", by: "Root")
        #expect(try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: [renewed, first]), to: leaf) == [first, renewed, leaf])

        let again = try Self.certificate("leaf", by: "leaf")
        let own = try Self.certificate("leaf", by: "leaf", years: 2021...2030)
        #expect(throws: IETF.RFC.`4158`.Error.issuer) {
            try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: [again]), to: own)
        }
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `the depth counts every certificate of the path`() throws {
        let leaf = try Self.leaf(by: "2")
        let intermediates = [try Self.certificate("1", by: "Root"), try Self.certificate("2", by: "1")]
        let anchors = [try Self.anchor("Root")]

        let three = Builder(anchors: anchors, intermediates: intermediates, limits: .init(certificates: 3))
        #expect(try Self.route(three, to: leaf).count == 3)
        let two = Builder(anchors: anchors, intermediates: intermediates, limits: .init(certificates: 2))
        #expect(throws: IETF.RFC.`4158`.Error.issuer) { try Self.route(two, to: leaf) }
    }

    static func explosion() throws -> [Certificate] {
        var certificates: [Certificate] = []
        for level in 1..<9 {
            for key in 0..<9 {
                certificates.append(try certificate("\(level)", key: "\(level).\(key)", by: "\(level + 1)"))
            }
        }
        return certificates
    }

    @Test
    func `a set made to give millions of paths ends at the bound`() throws {
        let leaf = try Self.leaf(by: "1")
        let trusted = try Self.key("9")
        var signatures = 0
        let lost = Builder(anchors: [try Self.anchor("Root")], intermediates: try Self.explosion())
        #expect(throws: IETF.RFC.`4158`.Error.limit(nil)) { try Self.route(lost, to: leaf) }

        let anchored = Builder(anchors: [try Self.anchor("9")], intermediates: try Self.explosion())
        #expect(throws: IETF.RFC.`4158`.Error.limit(.signature(certificate: 1))) {
            try anchored.route(to: leaf, at: Self.time(2026)) { _, key in
                signatures += 1
                return key == trusted
            }
        }
        #expect(signatures <= 200)
    }

    @Test func `the bound on paths is exact`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let anchors = [try Self.anchor("Root")]
        let intermediates = [try Self.certificate("Issuer", by: "Root")]

        let enough = Builder(anchors: anchors, intermediates: intermediates, limits: .init(paths: 2))
        #expect(try Self.route(enough, to: leaf).count == 2)
        let one = Builder(anchors: anchors, intermediates: intermediates, limits: .init(paths: 1))
        #expect(throws: IETF.RFC.`4158`.Error.limit(nil)) { try Self.route(one, to: leaf) }
        let none = Builder(anchors: [try Self.anchor("Issuer")], limits: .init(paths: 0))
        #expect(throws: IETF.RFC.`4158`.Error.limit(nil)) { try Self.route(none, to: leaf) }
    }

    @Test func `the error is that of the path that came nearest to its end`() throws {
        let forged = try Self.leaf(by: "Issuer", signedWith: "nobody")
        let good = try Self.certificate("Issuer", by: "Root")
        let lapsed = try Self.certificate("Issuer", by: "Root", years: 2010...2015)

        for intermediates in [[good, lapsed], [lapsed, good]] {
            #expect(throws: IETF.RFC.`4158`.Error.path(.signature(certificate: 1))) {
                try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: intermediates), to: forged)
            }
        }
        #expect(throws: IETF.RFC.`4158`.Error.path(.expired(certificate: 0))) {
            try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: [lapsed]), to: forged)
        }
        #expect(throws: IETF.RFC.`4158`.Error.issuer) { try Self.route(Builder(anchors: [Self.anchor("Root")]), to: forged) }
        #expect(throws: IETF.RFC.`4158`.Error.issuer) { try Self.route(Builder(anchors: []), to: forged) }
    }

    @Test func `a certificate that is no authority is no issuer`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let issuer = try Self.certificate("Issuer", by: "Root", isAuthority: false)
        #expect(throws: IETF.RFC.`4158`.Error.path(.notCertificateAuthority(certificate: 0))) {
            try Self.route(Builder(anchors: [Self.anchor("Root")], intermediates: [issuer]), to: leaf)
        }
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `a worse path that is tried first does not hide the error of a better one`() throws {
        let forged = try Self.certificate("leaf", by: "Issuer", signedWith: "nobody", isAuthority: false, identifiers: (nil, "wanted"))
        let lapsed = try Self.certificate("Issuer", key: "1", by: "Root", years: 2010...2015, identifiers: ("wanted", nil))
        let good = try Self.certificate("Issuer", by: "Root")
        let builder = Builder(anchors: [try Self.anchor("Root")], intermediates: [lapsed, good])

        #expect(throws: IETF.RFC.`4158`.Error.path(.signature(certificate: 1))) { try Self.route(builder, to: forged) }
    }

    @Test func `the bound on paths also holds between the issuers of one certificate`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let astray = try Self.certificate("Issuer", key: "1", by: "Unknown", years: 2025...2040)
        let good = try Self.certificate("Issuer", by: "Root")
        let anchors = [try Self.anchor("Root")]

        let two = Builder(anchors: anchors, intermediates: [astray, good], limits: .init(paths: 2))
        #expect(throws: IETF.RFC.`4158`.Error.limit(nil)) { try Self.route(two, to: leaf) }
        let one = Builder(anchors: anchors, intermediates: [astray, good], limits: .init(paths: 1))
        #expect(throws: IETF.RFC.`4158`.Error.limit(nil)) { try Self.route(one, to: leaf) }
        let three = Builder(anchors: anchors, intermediates: [astray, good], limits: .init(paths: 3))
        #expect(try Self.route(three, to: leaf) == [good, leaf])
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `a refused route makes the search go on to the next one`() throws {
        let builder = Builder(
            anchors: [try Self.anchor("root"), try Self.anchor("other")],
            intermediates: [
                try Self.certificate("C", by: "root"),
                try Self.certificate("C", by: "other"),
            ]
        )
        let other = try Self.anchor("other")
        let route = try builder.route(to: try Self.leaf(by: "C"), at: Self.time(2026), verifying: Self.verify) { $0.anchor == other }
        #expect(route.anchor == other)
    }

    @Test func `a search whose every valid route is refused says so`() throws {
        let builder = Builder(anchors: [try Self.anchor("root")])
        let leaf = try Self.leaf(by: "root")
        let time = try Self.time(2026)
        #expect(throws: IETF.RFC.`4158`.Error.refused) {
            try builder.route(to: leaf, at: time, verifying: Self.verify) { _ in false }
        }
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `the policy inputs hold for every path that is tried`() throws {
        let gold: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 6, 1, 4, 1, 55555, 2, 1]
        let leaf = try Self.certificate("leaf", by: "Issuer", isAuthority: false, policies: [gold])
        let plain = try Self.certificate("Issuer", by: "Root", years: 2025...2040)
        let golden = try Self.certificate("Issuer", by: "Root", policies: [gold])
        let anchors = [try Self.anchor("Root")]
        let policy = IETF.RFC.`5280`.Path.Policy(acceptable: [gold], requiresExplicitPolicy: true)

        let found = try Builder(anchors: anchors, intermediates: [plain, golden], policy: policy)
            .route(to: leaf, at: Self.time(2026), verifying: Self.verify)
        #expect(found.path.certificates == [golden, leaf])
        #expect(found.output.userConstrainedPolicies == [gold])

        let none = Builder(anchors: anchors, intermediates: [plain], policy: policy)
        #expect(throws: IETF.RFC.`4158`.Error.path(.policy(certificate: 0))) {
            try Self.route(none, to: leaf)
        }
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `an expired anchor does not hide the path through a cross signed certificate of its name and key`() throws {
        var expired = try Self.anchor("New")
        expired.validity = .init(notBefore: try Self.time(2010), notAfter: try Self.time(2015))
        let leaf = try Self.leaf(by: "New")
        let crossed = try Self.certificate("New", by: "Old")

        let builder = Builder(anchors: [expired, try Self.anchor("Old")], intermediates: [crossed])
        #expect(try Self.route(builder, to: leaf) == [crossed, leaf])
        #expect(throws: IETF.RFC.`4158`.Error.path(.anchorExpired)) {
            try Self.route(Builder(anchors: [expired]), to: leaf)
        }
    }

    @Test func `an anchor with a path length does not hide a path under another anchor`() throws {
        var bounded = try Self.anchor("New")
        bounded.pathLenConstraint = 0
        let leaf = try Self.leaf(by: "Issuer")
        let issuer = try Self.certificate("Issuer", by: "New")
        let crossed = try Self.certificate("New", by: "Old")

        let builder = Builder(anchors: [bounded, try Self.anchor("Old")], intermediates: [issuer, crossed])
        #expect(try Self.route(builder, to: leaf) == [crossed, issuer, leaf])
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `without a verifier of lists no revocation list is believed`() throws {
        let leaf = try Self.leaf(by: "Root")
        let algorithm = IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 3, 101, 112])
        let list = try IETF.RFC.`5280`.CertificateList(
            tbsCertList: .init(
                version: .v2,
                signature: algorithm,
                issuer: try Self.name("Root"),
                thisUpdate: try Self.time(2025),
                nextUpdate: try Self.time(2030)
            ),
            signatureAlgorithm: algorithm,
            signatureValue: ISO.`8824`.`1`.BitString(bytes: ArraySlice("Root".utf8))
        )
        let builder = Builder(anchors: [try Self.anchor("Root")], revocation: .init(lists: [list]))

        #expect(throws: IETF.RFC.`4158`.Error.path(.revocationUndetermined(certificate: 0))) {
            try Self.route(builder, to: leaf)
        }
        let believed = try builder.route(to: leaf, at: Self.time(2026), verifyingList: { _, _ in true }, verifying: Self.verify)
        #expect(believed.path.certificates == [leaf])
    }
}

extension `IETF.RFC.4158.Builder Tests` {
    @Test func `an issuer is valid in the first and the last moment of its period`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let last = try Self.certificate("Issuer", key: "1", by: "Root", years: 2010...2026)
        let lapsed = try Self.certificate("Issuer", key: "2", by: "Root", years: 2011...2025)
        #expect(try Self.tried([lapsed, last], leaf: leaf) == [last, lapsed])

        let first = try Self.certificate("Issuer", key: "3", by: "Root", years: 2026...2030)
        let future = try Self.certificate("Issuer", key: "4", by: "Root", years: 2027...2030)
        #expect(try Self.tried([future, first], leaf: leaf) == [first, future])
    }

    @Test func `issuers that nothing tells apart are tried in the order given`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let issuers = try (0..<30).map { try Self.certificate("Issuer", key: "\($0)", by: "Root") }
        #expect(try Self.tried(issuers, leaf: leaf) == issuers)
        #expect(try Self.tried(issuers.reversed(), leaf: leaf) == issuers.reversed())
    }

    @Test(arguments: [2020...2026, 2026...2030, nil])
    func `an anchor within its validity or without one replaces the certificate of its name and key`(years: ClosedRange<Int>?) throws {
        var anchor = try Self.anchor("New")
        anchor.validity = try years.map { .init(notBefore: try Self.time($0.lowerBound), notAfter: try Self.time($0.upperBound)) }
        let leaf = try Self.leaf(by: "New", signedWith: "nobody")
        let crossed = try Self.certificate("New", by: "Old")
        let builder = Builder(anchors: [anchor, try Self.anchor("Old")], intermediates: [crossed], limits: .init(paths: 1))

        #expect(throws: IETF.RFC.`4158`.Error.path(.signature(certificate: 0))) { try Self.route(builder, to: leaf) }
    }

    @Test func `an anchor with name constraints does not hide a path under another anchor`() throws {
        var bounded = try Self.anchor("New")
        bounded.nameConstraints = .init(permittedSubtrees: [.init(base: .directoryName(try Self.name("Elsewhere")))])
        let leaf = try Self.leaf(by: "New")
        let crossed = try Self.certificate("New", by: "Old")

        let builder = Builder(anchors: [bounded, try Self.anchor("Old")], intermediates: [crossed])
        #expect(try Self.route(builder, to: leaf) == [crossed, leaf])
        #expect(throws: IETF.RFC.`4158`.Error.path(.nameNotPermitted(certificate: 0, name: .directoryName(try Self.name("leaf"))))) {
            try Self.route(Builder(anchors: [bounded]), to: leaf)
        }
    }

    @Test func `the bound on paths is reached at an issuer that leads nowhere`() throws {
        let leaf = try Self.leaf(by: "Issuer")
        let astray = try ["1", "2"].map { try Self.certificate("Issuer", key: $0, by: "Unknown") }
        let anchors = [try Self.anchor("Root")]

        #expect(throws: IETF.RFC.`4158`.Error.limit(nil)) {
            try Self.route(Builder(anchors: anchors, intermediates: astray, limits: .init(paths: 1)), to: leaf)
        }
        #expect(throws: IETF.RFC.`4158`.Error.issuer) {
            try Self.route(Builder(anchors: anchors, intermediates: astray, limits: .init(paths: 2)), to: leaf)
        }
    }

    @Test func `an issuer whose key identifier cannot be read ranks as one without it`() throws {
        let leaf = try Self.leaf(by: "Issuer", issuerKey: "wanted")
        let unreadable = IETF.RFC.`5280`.Extension(
            extnID: IETF.RFC.`5280`.SubjectKeyIdentifier.extensionID,
            critical: false,
            extnValue: .init(contentBytes: [0x05, 0x00])
        )
        let broken = try Self.certificate("Issuer", key: "1", by: "Root", others: [unreadable])
        let wanted = try Self.certificate("Issuer", key: "2", by: "Root", identifiers: ("wanted", nil))
        let other = try Self.certificate("Issuer", key: "3", by: "Root", identifiers: ("other", nil))

        #expect(try Self.tried([other, broken, wanted], leaf: leaf) == [wanted, broken, other])
    }
}
