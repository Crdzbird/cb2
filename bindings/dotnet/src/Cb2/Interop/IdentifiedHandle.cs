namespace Cb2.Interop;

/// <summary>
/// A key whose id can change. The C library lets any number of threads read such a key, and one alone change it.
/// </summary>
internal abstract class IdentifiedHandle : NativeHandle
{
    private readonly ReaderWriterLockSlim _access = new(LockRecursionPolicy.SupportsRecursion);

    public Scope Reading()
    {
        _access.EnterReadLock();
        return new Scope(_access, exclusive: false);
    }

    public Scope Changing()
    {
        _access.EnterWriteLock();
        return new Scope(_access, exclusive: true);
    }

    internal readonly ref struct Scope(ReaderWriterLockSlim access, bool exclusive)
    {
        public void Dispose()
        {
            if (exclusive)
            {
                access.ExitWriteLock();
                return;
            }
            access.ExitReadLock();
        }
    }
}
