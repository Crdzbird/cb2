using System.Security.Cryptography;
using Paseto;
using Paseto.Builder;
using Paseto.Cryptography.Key;

namespace Cb2.Benchmarks;

internal sealed class PasetoPublicCase() : PasetoCase(Purpose.Public)
{
    private readonly PasetoAsymmetricKeyPair _pair =
        new PasetoBuilder().UseV4(Purpose.Public).GenerateAsymmetricKeyPair(RandomNumberGenerator.GetBytes(32));

    protected override PasetoKey Issuing => _pair.SecretKey;

    protected override PasetoKey Verifying => _pair.PublicKey;
}
