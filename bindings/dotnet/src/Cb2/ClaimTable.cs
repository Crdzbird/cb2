using System.Text.Json;
using Cb2.Interop;

namespace Cb2;

/// <summary>
/// A list of strings that an issuer and its readers agree on, such as the name of the issuer and its audiences. A
/// compact token made under a table carries their position instead of their text, and opens only under the same table,
/// with the same entries in the same order. Any number of threads may use one table at once.
/// </summary>
public sealed class ClaimTable : IDisposable
{
    /// <summary>The length of the digest of a table.</summary>
    public const int DigestBytes = 32;

    private readonly ClaimTableHandle _handle;

    /// <summary>A table of these entries, in this order.</summary>
    /// <param name="entries">1 to 256 strings, none of them empty or repeated.</param>
    /// <exception cref="Cb2Exception">The entries do not make a table.</exception>
    public ClaimTable(params string[] entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        using var utf8 = new Utf8Buffer();
        using (var json = new Utf8JsonWriter(utf8))
        {
            json.WriteStartArray();
            foreach (var entry in entries)
                json.WriteStringValue(entry);
            json.WriteEndArray();
        }
        NativeResult.Check(NativeMethods.ClaimTableFromJson(utf8.Bytes, utf8.Length, out _handle));
        Entries = Array.AsReadOnly([.. entries]);
    }

    /// <summary>The entries, in order.</summary>
    public IReadOnlyList<string> Entries { get; }

    /// <summary>The digest of the table, by which an issuer and a reader can tell that theirs are the same.</summary>
    /// <returns>The digest, of <see cref="DigestBytes"/> bytes.</returns>
    public byte[] Digest()
    {
        NativeResult.Check(NativeMethods.ClaimTableDigest(_handle, out var digest));
        return NativeResult.Bytes(digest, DigestBytes);
    }

    /// <summary>Releases the table. A table that is never disposed is released when it is collected.</summary>
    public void Dispose() => _handle.Dispose();

    internal static ClaimTableHandle HandleOf(ClaimTable? table) => table?._handle ?? ClaimTableHandle.None;
}
