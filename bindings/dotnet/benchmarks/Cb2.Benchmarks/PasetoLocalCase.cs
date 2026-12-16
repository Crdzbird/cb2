using Paseto;
using Paseto.Builder;
using Paseto.Cryptography.Key;

namespace Cb2.Benchmarks;

internal sealed class PasetoLocalCase() : PasetoCase(Purpose.Local)
{
    private readonly PasetoSymmetricKey _key = new PasetoBuilder().UseV4(Purpose.Local).GenerateSymmetricKey();

    protected override PasetoKey Issuing => _key;

    protected override PasetoKey Verifying => _key;
}
