import Cardinal
import IETF_RFC_5280

extension IETF.RFC.`4158` {
    struct Search {
        let anchors: [IETF.RFC.`5280`.TrustAnchor]
        let issuers: [Candidate]
        let limits: Limits
        let policy: IETF.RFC.`5280`.Path.Policy
        let revocation: IETF.RFC.`5280`.Revocation?
        let time: IETF.RFC.`5280`.Time
        var paths: Cardinal = 0
        var best: (left: Cardinal, error: IETF.RFC.`5280`.Path.Error)?
        var refused = false
    }
}

extension IETF.RFC.`4158`.Search {

    init(_ builder: IETF.RFC.`4158`.Builder, time: IETF.RFC.`5280`.Time) {
        let trusted = builder.anchors.filter { Self.isUnlimited($0, at: time) }
        var seen: Set<IETF.RFC.`5280`.Certificate> = []
        let usable = builder.intermediates.filter {
            !Self.holds(trusted, IETF.RFC.`5280`.TrustAnchor(subject: $0)) && seen.insert($0).inserted
        }
        var revocation = builder.revocation
        revocation?.certificates += usable
        self.init(
            anchors: builder.anchors,
            issuers: usable.map(IETF.RFC.`4158`.Candidate.init),
            limits: builder.limits,
            policy: builder.policy,
            revocation: revocation,
            time: time
        )
    }

    private static func isUnlimited(_ anchor: IETF.RFC.`5280`.TrustAnchor, at time: IETF.RFC.`5280`.Time) -> Bool {
        guard anchor.nameConstraints == nil, anchor.pathLenConstraint == nil else { return false }
        guard let validity = anchor.validity else { return true }
        return validity.notBefore <= time && time <= validity.notAfter
    }

    private static func holds(_ entities: [IETF.RFC.`5280`.TrustAnchor], _ entity: IETF.RFC.`5280`.TrustAnchor) -> Bool {
        entities.contains { $0.subjectPublicKeyInfo == entity.subjectPublicKeyInfo && $0.name.matches(entity.name) }
    }

    mutating func route(
        through certificates: [IETF.RFC.`5280`.Certificate],
        verifying signature: (IETF.RFC.`5280`.Certificate, IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool,
        verifyingList listSignature: (IETF.RFC.`5280`.CertificateList, IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool,
        accepting: (IETF.RFC.`4158`.Route) -> Bool
    ) -> Outcome {
        guard let last = certificates.last, Cardinal(UInt(certificates.count)) <= limits.certificates else { return .none }
        let issuer = last.tbsCertificate.issuer
        let path = IETF.RFC.`5280`.Path(certificates.reversed())
        for anchor in anchors.filter({ $0.name.matches(issuer) }) {
            guard paths < limits.paths else { return .limit }
            paths = paths.add.saturating(.one)
            do throws(IETF.RFC.`5280`.Path.Error) {
                let output = try path.validate(
                    from: anchor,
                    at: time,
                    policy: policy,
                    revocation: { certificate, _ in
                        revocation?.status(of: certificate, from: anchor, at: time, verifying: signature, verifyingList: listSignature) ?? .unrevoked
                    },
                    verifying: signature
                )
                let route = IETF.RFC.`4158`.Route(anchor: anchor, path: path, output: output)
                if accepting(route) { return .found(route) }
                refused = true
            } catch {
                note(error, of: certificates.count)
            }
        }
        let entities = certificates.map(IETF.RFC.`5280`.TrustAnchor.init(subject:))
        let next = issuers.filter { $0.entity.name.matches(issuer) && !Self.holds(entities, $0.entity) }
        for candidate in IETF.RFC.`4158`.Candidate.ranked(next, for: last, at: time) {
            guard paths < limits.paths else { return .limit }
            paths = paths.add.saturating(.one)
            let extended = certificates + [candidate.certificate]
            switch route(through: extended, verifying: signature, verifyingList: listSignature, accepting: accepting) {
            case .none: continue
            case let outcome: return outcome
            }
        }
        return .none
    }

    mutating func note(_ error: IETF.RFC.`5280`.Path.Error, of count: Int) {
        let left = Cardinal(UInt(count)).subtract.saturating(error.certificate ?? 0)
        guard best.map({ left < $0.left }) ?? true else { return }
        best = (left, error)
    }
}
