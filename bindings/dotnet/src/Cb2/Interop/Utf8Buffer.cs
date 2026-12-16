using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Cb2.Interop;

/// <summary>UTF-8 text for one native call, in a pooled array that is wiped before it goes back.</summary>
internal sealed class Utf8Buffer : IBufferWriter<byte>, IDisposable
{
    private const int InitialSize = 512;

    private byte[] _array;
    private int _length;

    public Utf8Buffer(int size = InitialSize)
    {
        _array = ArrayPool<byte>.Shared.Rent(size);
    }

    public Utf8Buffer(string text)
        : this(Encoding.UTF8.GetMaxByteCount(text.Length))
    {
        _length = Encoding.UTF8.GetBytes(text, _array);
    }

    public ReadOnlySpan<byte> Bytes => _array.AsSpan(0, _length);

    public nuint Length => (nuint)_length;

    public void Advance(int count) => _length += count;

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        Reserve(sizeHint);
        return _array.AsMemory(_length);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        Reserve(sizeHint);
        return _array.AsSpan(_length);
    }

    public void Dispose()
    {
        Release(_array, _length);
        _array = [];
        _length = 0;
    }

    private static void Release(byte[] array, int used)
    {
        CryptographicOperations.ZeroMemory(array.AsSpan(0, used));
        ArrayPool<byte>.Shared.Return(array);
    }

    private void Reserve(int sizeHint)
    {
        var needed = _length + Math.Max(sizeHint, 1);
        if (needed <= _array.Length)
            return;
        var larger = ArrayPool<byte>.Shared.Rent(Math.Max(needed, _array.Length * 2));
        Bytes.CopyTo(larger);
        Release(_array, _length);
        _array = larger;
    }
}
