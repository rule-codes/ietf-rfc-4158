import Cardinal
import IETF_RFC_5280

extension IETF.RFC.`4158` {
    struct Search {
        let anchors: [IETF.RFC.`5280`.Name: [IETF.RFC.`5280`.TrustAnchor]]
        let issuers: [IETF.RFC.`5280`.Name: [Candidate]]
        let limits: Limits
        let time: IETF.RFC.`5280`.Time
        var paths: Cardinal = 0
        var best: (left: Cardinal, error: IETF.RFC.`5280`.Path.Error)?
        var refused = false
    }
}

extension IETF.RFC.`4158`.Search {

    init(_ builder: IETF.RFC.`4158`.Builder, time: IETF.RFC.`5280`.Time) {
        let trusted = Set(builder.anchors)
        var seen: Set<IETF.RFC.`5280`.Certificate> = []
        let usable = builder.intermediates.filter {
            !trusted.contains(IETF.RFC.`5280`.TrustAnchor($0)) && seen.insert($0).inserted
        }
        self.init(
            anchors: Dictionary(grouping: builder.anchors, by: \.name),
            issuers: Dictionary(grouping: usable.map(IETF.RFC.`4158`.Candidate.init), by: \.entity.name),
            limits: builder.limits,
            time: time
        )
    }

    mutating func route(
        through certificates: [IETF.RFC.`5280`.Certificate],
        verifying signature: (IETF.RFC.`5280`.Certificate, IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool,
        accepting: (IETF.RFC.`4158`.Route) -> Bool
    ) -> Outcome {
        guard let last = certificates.last, Cardinal(UInt(certificates.count)) <= limits.certificates else { return .none }
        let issuer = last.tbsCertificate.issuer
        let path = IETF.RFC.`5280`.Path(certificates.reversed())
        for anchor in anchors[issuer] ?? [] {
            guard paths < limits.paths else { return .limit }
            paths += .one
            do throws(IETF.RFC.`5280`.Path.Error) {
                try path.validate(from: anchor, at: time, verifying: signature)
                let route = IETF.RFC.`4158`.Route(anchor: anchor, path: path)
                if accepting(route) { return .found(route) }
                refused = true
            } catch {
                note(error, of: certificates.count)
            }
        }
        let entities = certificates.map(IETF.RFC.`5280`.TrustAnchor.init)
        let next = (issuers[issuer] ?? []).filter { !entities.contains($0.entity) }
        for candidate in IETF.RFC.`4158`.Candidate.ranked(next, for: last, at: time) {
            guard paths < limits.paths else { return .limit }
            paths += .one
            switch route(through: certificates + [candidate.certificate], verifying: signature, accepting: accepting) {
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
