import Cb2
import Foundation
import Testing

/// The holder proof vectors of tests/vectors/proofs.json, which the C++
/// reference generated, decided the way tests/test_vectors.cpp decides
/// them: every proof, local and public, gives the recorded verdict, and
/// every request target normalizes as recorded. The file is read from the
/// repository, which a simulator can reach as well as the host.
@Suite struct ProofVectorTests {
    static func document() -> [String: Any] {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 {
            url.deleteLastPathComponent()
        }
        url.appendPathComponent("tests/vectors/proofs.json")
        guard let data = try? Data(contentsOf: url),
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return [:]
        }
        return object
    }

    static func unhex(_ hex: String) -> Data {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16) ?? 0)
            index = next
        }
        return Data(bytes)
    }

    static func verdict(_ test: [String: Any], in doc: [String: Any]) -> String {
        let tokens = doc["access-tokens"] as? [String: Any] ?? [:]
        let access = tokens[test["access-token"] as? String ?? ""] as? [String: Any] ?? [:]
        let o = test["rules"] as? [String: Any] ?? [:]
        let request = test["request"] as? [String: Any] ?? [:]
        let proof = test["proof"] as? String ?? ""
        var rules = Rules(
            issuer: doc["issuer"] as? String, audience: doc["audience"] as? String,
            now: (o["now"] as? NSNumber)?.int64Value)
        rules.clockSkew = (o["clock-skew"] as? NSNumber)?.int64Value
        rules.requireCnf = o["require-cnf"] as? Bool
        rules.ignoreCnf = o["ignore-cnf"] as? Bool
        if !proof.isEmpty {
            rules.proof = proof
            rules.request = HolderRequest(
                htm: request["htm"] as? String ?? "", htu: request["htu"] as? String ?? "",
                nonce: request["nonce"] as? String)
            rules.proofLifetime = (o["proof-lifetime"] as? NSNumber)?.int64Value
            rules.proofSeenJti = o["seen-jti"] as? [String] ?? []
        }
        let token = access["token"] as? String ?? ""
        do {
            if access["purpose"] as? String == "local" {
                let key = try LocalKey(bytes: unhex(access["key"] as? String ?? ""))
                _ = try Token.open(token, key: key, rules: rules)
                return "ok"
            }
            let key = try PublicKey(bytes: unhex(access["issuer-public-key"] as? String ?? ""))
            _ = try Token.verify(token, key: key, rules: rules)
            return "ok"
        } catch {
            return error.name
        }
    }

    @Test("every holder proof vector gives its recorded verdict") func everyHolderProofVectorGivesItsVerdict() {
        let doc = Self.document()
        let tests = doc["tests"] as? [[String: Any]] ?? []
        let local = tests.filter { ($0["proof"] as? String ?? "").hasPrefix("cb2.holder-local.") }
        #expect(tests.count >= 50)
        #expect(local.count >= 20)
        for test in tests {
            #expect(Self.verdict(test, in: doc) == test["expect"] as? String, "\(test["name"] ?? "")")
        }
    }

    @Test("every request target normalizes as recorded") func everyTargetNormalizesAsRecorded() {
        let cases = Self.document()["normalisation"] as? [[String: Any]] ?? []
        #expect(!cases.isEmpty)
        for entry in cases {
            let input = entry["input"] as? String ?? ""
            guard let output = entry["output"] as? String else {
                #expect(throws: Cb2Error.argument) { try Holder.normalizeTarget(input) }
                continue
            }
            #expect((try? Holder.normalizeTarget(input)) == output, "\(input)")
        }
    }
}
