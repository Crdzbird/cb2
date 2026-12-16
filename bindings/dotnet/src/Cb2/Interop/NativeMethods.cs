using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Cb2.Interop;

/// <summary>
/// The functions of bindings/c/include/cb2_c.h that this package calls. Texts and bytes are borrowed for the call;
/// results are released with <see cref="FreeWiped"/>.
/// </summary>
internal static partial class NativeMethods
{
    private const string Library = "cb2_c";

    [LibraryImport(Library, EntryPoint = "cb2_version")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint Version();

    [LibraryImport(Library, EntryPoint = "cb2_has_public")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int HasPublic();

    [LibraryImport(Library, EntryPoint = "cb2_has_seal")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int HasSeal();

    [LibraryImport(Library, EntryPoint = "cb2_error_name")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint ErrorName(int code);

    [LibraryImport(Library, EntryPoint = "cb2_free_wiped")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void FreeWiped(nint p, nuint len);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_generate")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int LocalKeyGenerate(out LocalKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_from_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int LocalKeyFromBytes(ReadOnlySpan<byte> bytes, nuint len, out LocalKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_from_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int LocalKeyFromPaserk(ReadOnlySpan<byte> text, nuint len, out LocalKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_to_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint LocalKeyToPaserk(LocalKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_paserk_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint LocalKeyPaserkId(LocalKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint LocalKeyKeyId(LocalKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_set_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int LocalKeySetKeyId(LocalKeyHandle key, ReadOnlySpan<byte> id, nuint len);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_clear_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void LocalKeyClearKeyId(LocalKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_local_key_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void LocalKeyFree(nint key);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_generate")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecretKeyGenerate(out SecretKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_from_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecretKeyFromBytes(ReadOnlySpan<byte> bytes, nuint len, out SecretKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_from_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecretKeyFromPaserk(ReadOnlySpan<byte> text, nuint len, out SecretKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_to_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint SecretKeyToPaserk(SecretKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_public_key")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecretKeyPublicKey(SecretKeyHandle key, out PublicKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint SecretKeyKeyId(SecretKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_set_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecretKeySetKeyId(SecretKeyHandle key, ReadOnlySpan<byte> id, nuint len);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_clear_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void SecretKeyClearKeyId(SecretKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_secret_key_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void SecretKeyFree(nint key);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_from_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int PublicKeyFromBytes(ReadOnlySpan<byte> bytes, nuint len, out PublicKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_from_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int PublicKeyFromPaserk(ReadOnlySpan<byte> text, nuint len, out PublicKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_to_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint PublicKeyToPaserk(PublicKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_paserk_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint PublicKeyPaserkId(PublicKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint PublicKeyKeyId(PublicKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_set_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int PublicKeySetKeyId(PublicKeyHandle key, ReadOnlySpan<byte> id, nuint len);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_clear_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void PublicKeyClearKeyId(PublicKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_public_key_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void PublicKeyFree(nint key);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_generate")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int RecipientKeyGenerate(out RecipientKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_from_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int RecipientKeyFromBytes(
        ReadOnlySpan<byte> bytes, nuint len, out RecipientKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_from_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int RecipientKeyFromPaserk(
        ReadOnlySpan<byte> text, nuint len, out RecipientKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_to_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint RecipientKeyToPaserk(RecipientKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_public_key")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int RecipientKeyPublicKey(RecipientKeyHandle key, out RecipientPublicKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_paserk_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint RecipientKeyPaserkId(RecipientKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_key_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void RecipientKeyFree(nint key);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_public_key_from_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int RecipientPublicKeyFromBytes(
        ReadOnlySpan<byte> bytes, nuint len, out RecipientPublicKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_public_key_from_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int RecipientPublicKeyFromPaserk(
        ReadOnlySpan<byte> text, nuint len, out RecipientPublicKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_public_key_to_paserk")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint RecipientPublicKeyToPaserk(RecipientPublicKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_public_key_paserk_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial nint RecipientPublicKeyPaserkId(RecipientPublicKeyHandle key);

    [LibraryImport(Library, EntryPoint = "cb2_recipient_public_key_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void RecipientPublicKeyFree(nint key);

    [LibraryImport(Library, EntryPoint = "cb2_local_seal")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int LocalSeal(
        LocalKeyHandle key, ReadOnlySpan<byte> message, nuint messageLength, ReadOnlySpan<byte> footer,
        nuint footerLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength, out nint token,
        out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_local_open")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int LocalOpen(
        LocalKeyHandle key, ReadOnlySpan<byte> token, nuint tokenLength, ReadOnlySpan<byte> footer,
        nuint footerLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength, nuint maxTokenBytes,
        out nint message, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_public_sign")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int PublicSign(
        SecretKeyHandle key, ReadOnlySpan<byte> message, nuint messageLength, ReadOnlySpan<byte> footer,
        nuint footerLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength, out nint token,
        out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_public_verify")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int PublicVerify(
        PublicKeyHandle key, ReadOnlySpan<byte> token, nuint tokenLength, ReadOnlySpan<byte> footer,
        nuint footerLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength, nuint maxTokenBytes,
        out nint message, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_token_seal")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int TokenSeal(
        LocalKeyHandle key, ReadOnlySpan<byte> claimsJson, nuint claimsLength, ReadOnlySpan<byte> implicitAssertion,
        nuint implicitLength, out nint token, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_token_sign")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int TokenSign(
        SecretKeyHandle key, ReadOnlySpan<byte> claimsJson, nuint claimsLength, ReadOnlySpan<byte> implicitAssertion,
        nuint implicitLength, out nint token, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_token_open")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static unsafe partial int TokenOpen(
        LocalKeyHandle key, ReadOnlySpan<byte> token, nuint tokenLength, ReadOnlySpan<byte> rulesJson,
        nuint rulesLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> replay,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> proofReplay, nint user, out nint claims,
        out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_token_verify")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static unsafe partial int TokenVerify(
        PublicKeyHandle key, ReadOnlySpan<byte> token, nuint tokenLength, ReadOnlySpan<byte> rulesJson,
        nuint rulesLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> replay,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> proofReplay, nint user, out nint claims,
        out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_peek_key_id")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int PeekKeyId(ReadOnlySpan<byte> token, nuint tokenLength, out nint id);

    [LibraryImport(Library, EntryPoint = "cb2_compact_peek_key_digest")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int CompactPeekKeyDigest(ReadOnlySpan<byte> token, nuint tokenLength, out nint digest);

    [LibraryImport(Library, EntryPoint = "cb2_compact_key_digest")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int CompactKeyDigest(ReadOnlySpan<byte> id, nuint len, out nint digest);

    [LibraryImport(Library, EntryPoint = "cb2_claim_table_from_json")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ClaimTableFromJson(
        ReadOnlySpan<byte> entriesJson, nuint len, out ClaimTableHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_claim_table_digest")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ClaimTableDigest(ClaimTableHandle table, out nint digest);

    [LibraryImport(Library, EntryPoint = "cb2_claim_table_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void ClaimTableFree(nint table);

    [LibraryImport(Library, EntryPoint = "cb2_compact_seal_with_table")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int CompactSeal(
        LocalKeyHandle key, ClaimTableHandle table, ReadOnlySpan<byte> claimsJson, nuint claimsLength,
        ReadOnlySpan<byte> implicitAssertion, nuint implicitLength, out nint token, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_compact_sign_with_table")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int CompactSign(
        SecretKeyHandle key, ClaimTableHandle table, ReadOnlySpan<byte> claimsJson, nuint claimsLength,
        ReadOnlySpan<byte> implicitAssertion, nuint implicitLength, out nint token, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_compact_open_with_table")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static unsafe partial int CompactOpen(
        LocalKeyHandle key, ClaimTableHandle table, ReadOnlySpan<byte> token, nuint tokenLength,
        ReadOnlySpan<byte> rulesJson, nuint rulesLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> replay,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> proofReplay, nint user, out nint claims,
        out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_compact_verify_with_table")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static unsafe partial int CompactVerify(
        PublicKeyHandle key, ClaimTableHandle table, ReadOnlySpan<byte> token, nuint tokenLength,
        ReadOnlySpan<byte> rulesJson, nuint rulesLength, ReadOnlySpan<byte> implicitAssertion, nuint implicitLength,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> replay,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> proofReplay, nint user, out nint claims,
        out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_holder_prove")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int HolderProve(
        SecretKeyHandle client, ReadOnlySpan<byte> htm, nuint htmLength, ReadOnlySpan<byte> htu, nuint htuLength,
        ReadOnlySpan<byte> nonce, nuint nonceLength, ReadOnlySpan<byte> accessToken, nuint accessLength,
        ReadOnlySpan<byte> jti, nuint jtiLength, long now, long lifetime, out nint proof, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_holder_prove_local")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int HolderProveLocal(
        LocalKeyHandle proofKey, ReadOnlySpan<byte> htm, nuint htmLength, ReadOnlySpan<byte> htu, nuint htuLength,
        ReadOnlySpan<byte> nonce, nuint nonceLength, ReadOnlySpan<byte> accessToken, nuint accessLength,
        ReadOnlySpan<byte> jti, nuint jtiLength, long now, long lifetime, out nint proof, out nuint length);

    [LibraryImport(Library, EntryPoint = "cb2_holder_normalize_target")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int HolderNormalizeTarget(ReadOnlySpan<byte> uri, nuint len, out nint result);

    [LibraryImport(Library, EntryPoint = "cb2_wrap")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Wrap(LocalKeyHandle wrapping, LocalKeyHandle key, out nint result);

    [LibraryImport(Library, EntryPoint = "cb2_unwrap")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Unwrap(
        ReadOnlySpan<byte> text, nuint len, LocalKeyHandle wrapping, out LocalKeyHandle result);

    [LibraryImport(Library, EntryPoint = "cb2_seal")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Seal(RecipientPublicKeyHandle to, LocalKeyHandle key, out nint result);

    [LibraryImport(Library, EntryPoint = "cb2_unseal")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Unseal(
        ReadOnlySpan<byte> text, nuint len, RecipientKeyHandle by, out LocalKeyHandle result);
}
