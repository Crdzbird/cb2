using System.Security.Cryptography;
using Cb2.Interop;

namespace Cb2;

/// <summary>
/// Proofs that whoever sends a token is the one it was issued to. The issuer binds the token to a key of the client
/// through <see cref="Claims.Confirmation"/>; the client sends a fresh proof with every request; the server checks it
/// through <see cref="Rules.Proof"/>, <see cref="Rules.Request"/> and <see cref="Rules.ProofReplay"/>.
/// </summary>
public static class Holder
{
    private const int IdBytes = 16;

    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(1);

    /// <summary>Proves that this client holds the signing key a token is bound to.</summary>
    /// <param name="client">The key the token is bound to.</param>
    /// <param name="request">The request the proof goes with.</param>
    /// <param name="accessToken">The token the proof goes with.</param>
    /// <param name="id">A unique id for the proof; a random one when null.</param>
    /// <param name="issuedAt">The time of the proof; now when null.</param>
    /// <param name="lifetime">How long the proof is good for, in whole seconds; one minute when null.</param>
    /// <returns>The proof.</returns>
    /// <exception cref="Cb2Exception">
    /// The target is not an absolute http or https URI, or the id is refused.
    /// </exception>
    public static string Prove(
        SecretKey client, HolderRequest request, string accessToken, string? id = null,
        DateTimeOffset? issuedAt = null, TimeSpan? lifetime = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(accessToken);
        using var method = new Utf8Buffer(request.Method);
        using var target = new Utf8Buffer(request.Target);
        using var nonce = new Utf8Buffer(request.Nonce ?? "");
        using var access = new Utf8Buffer(accessToken);
        using var jti = new Utf8Buffer(id ?? NewId());
        var time = (issuedAt ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        var seconds = WholeSeconds.Of(lifetime ?? DefaultLifetime);
        using var reading = client.Handle.Reading();
        NativeResult.Check(NativeMethods.HolderProve(
            client.Handle, method.Bytes, method.Length, target.Bytes, target.Length,
            request.Nonce is null ? default : nonce.Bytes, nonce.Length, access.Bytes, access.Length,
            jti.Bytes, jti.Length, time, seconds, out var proof, out var length));
        return NativeResult.Text(proof, length);
    }

    /// <summary>Proves that this client holds the proof key a shared-key token is bound to.</summary>
    /// <param name="proofKey">The key the token is bound to.</param>
    /// <param name="request">The request the proof goes with.</param>
    /// <param name="accessToken">The token the proof goes with.</param>
    /// <param name="id">A unique id for the proof; a random one when null.</param>
    /// <param name="issuedAt">The time of the proof; now when null.</param>
    /// <param name="lifetime">How long the proof is good for, in whole seconds; one minute when null.</param>
    /// <returns>The proof.</returns>
    /// <exception cref="Cb2Exception">
    /// The target is not an absolute http or https URI, or the id is refused.
    /// </exception>
    public static string Prove(
        LocalKey proofKey, HolderRequest request, string accessToken, string? id = null,
        DateTimeOffset? issuedAt = null, TimeSpan? lifetime = null)
    {
        ArgumentNullException.ThrowIfNull(proofKey);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(accessToken);
        using var method = new Utf8Buffer(request.Method);
        using var target = new Utf8Buffer(request.Target);
        using var nonce = new Utf8Buffer(request.Nonce ?? "");
        using var access = new Utf8Buffer(accessToken);
        using var jti = new Utf8Buffer(id ?? NewId());
        var time = (issuedAt ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        var seconds = WholeSeconds.Of(lifetime ?? DefaultLifetime);
        using var reading = proofKey.Handle.Reading();
        NativeResult.Check(NativeMethods.HolderProveLocal(
            proofKey.Handle, method.Bytes, method.Length, target.Bytes, target.Length,
            request.Nonce is null ? default : nonce.Bytes, nonce.Length, access.Bytes, access.Length,
            jti.Bytes, jti.Length, time, seconds, out var proof, out var length));
        return NativeResult.Text(proof, length);
    }

    /// <summary>
    /// The form in which a proof binds a request target: scheme and host in lower case, without the default port, the
    /// query and the fragment.
    /// </summary>
    /// <param name="target">An absolute http or https URI.</param>
    /// <returns>The normalised target.</returns>
    /// <exception cref="Cb2Exception">The target is anything else.</exception>
    public static string NormalizeTarget(string target)
    {
        ArgumentNullException.ThrowIfNull(target);
        using var utf8 = new Utf8Buffer(target);
        NativeResult.Check(NativeMethods.HolderNormalizeTarget(utf8.Bytes, utf8.Length, out var normalized));
        return NativeResult.RequiredText(normalized);
    }

    private static string NewId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(IdBytes));
}
