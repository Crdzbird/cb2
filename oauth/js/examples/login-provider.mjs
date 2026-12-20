import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";

/**
 * Stands in for Google, Auth0, Entra or Keycloak, so that the example runs
 * without an account. A real provider signs the user in, makes the JWT and
 * publishes its keys; your server does none of this.
 */
export async function loginProvider() {
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const keys = { keys: [{ ...await exportJWK(publicKey), kid: "login-1", alg: "ES256" }] };
    const signIn = (user) => new SignJWT({ client_id: "web", scope: "read write" })
        .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: "login-1" })
        .setIssuer("https://login.example").setAudience("my-api").setSubject(user)
        .setExpirationTime("10m").sign(privateKey);
    return { keys, signIn };
}

export const readJwt = decodeJwt;
