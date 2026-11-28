package com.cipherbird.cb2.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.cipherbird.cb2.Cb2Exception;
import com.cipherbird.cb2.Holder;
import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.PublicKey;
import com.cipherbird.cb2.Rules;
import com.cipherbird.cb2.Token;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * The holder proof vectors of tests/vectors/proofs.json, which the C++
 * reference generated, decided on the device the way tests/test_vectors.cpp
 * decides them: every proof, local and public, gives the recorded verdict,
 * and every request target normalizes as recorded.
 */
@RunWith(AndroidJUnit4.class)
public final class ProofVectorsTest {
    private static JSONObject vectors() throws IOException, JSONException {
        try (InputStream in = InstrumentationRegistry.getInstrumentation().getContext().getAssets()
                .open("proofs.json")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int n = in.read(buffer); n > 0; n = in.read(buffer)) {
                out.write(buffer, 0, n);
            }
            return new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    private static byte[] unhex(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    private static String verdict(JSONObject doc, JSONObject test) throws JSONException {
        JSONObject access = doc.getJSONObject("access-tokens").getJSONObject(test.getString("access-token"));
        JSONObject o = test.getJSONObject("rules");
        JSONObject request = test.getJSONObject("request");
        String proof = test.getString("proof");
        Rules rules = new Rules()
                .issuer(doc.getString("issuer"))
                .audience(doc.getString("audience"))
                .now(o.getLong("now"))
                .clockSkew(o.getLong("clock-skew"))
                .requireCnf(o.getBoolean("require-cnf"))
                .ignoreCnf(o.getBoolean("ignore-cnf"));
        if (!proof.isEmpty()) {
            JSONArray seen = o.getJSONArray("seen-jti");
            List<String> ids = new ArrayList<>();
            for (int i = 0; i < seen.length(); i++) {
                ids.add(seen.getString(i));
            }
            String nonce = request.has("nonce") ? request.getString("nonce") : null;
            rules.proof(proof)
                    .request(request.getString("htm"), request.getString("htu"), nonce)
                    .proofLifetime(o.getLong("proof-lifetime"))
                    .proofSeenJti(ids);
        }
        String token = access.getString("token");
        try {
            if (access.getString("purpose").equals("local")) {
                try (LocalKey key = LocalKey.fromBytes(unhex(access.getString("key")))) {
                    Token.open(key, token, rules);
                }
                return "ok";
            }
            try (PublicKey key = PublicKey.fromBytes(unhex(access.getString("issuer-public-key")))) {
                Token.verify(key, token, rules);
            }
            return "ok";
        } catch (Cb2Exception e) {
            return e.name();
        }
    }

    @Test
    public void everyProofVectorGivesItsRecordedVerdict() throws Exception {
        JSONObject doc = vectors();
        JSONArray tests = doc.getJSONArray("tests");
        int local = 0;
        for (int i = 0; i < tests.length(); i++) {
            JSONObject t = tests.getJSONObject(i);
            if (t.getString("proof").startsWith("cb2.holder-local.")) {
                local++;
            }
            assertEquals(t.getString("name"), t.getString("expect"), verdict(doc, t));
        }
        assertTrue("at least 50 vectors", tests.length() >= 50);
        assertTrue("at least 20 local proofs", local >= 20);
    }

    @Test
    public void everyTargetNormalizesAsRecorded() throws Exception {
        JSONArray cases = vectors().getJSONArray("normalisation");
        assertTrue(cases.length() > 0);
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            String input = c.getString("input");
            if (c.isNull("output")) {
                try {
                    Holder.normalizeTarget(input);
                    throw new AssertionError("accepted " + input);
                } catch (Cb2Exception e) {
                    assertEquals(input, "argument", e.name());
                }
                continue;
            }
            assertEquals(input, c.getString("output"), Holder.normalizeTarget(input));
        }
    }
}
