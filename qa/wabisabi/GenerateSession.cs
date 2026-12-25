using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NBitcoin.Secp256k1;
using Sha256 = System.Security.Cryptography.SHA256;
using WabiSabi.CredentialRequesting;
using WabiSabi.Crypto;
using WabiSabi.Crypto.Groups;
using WabiSabi.Crypto.Randomness;
using WabiSabi.Crypto.ZeroKnowledge;
using WabiSabi;

const long maxAmount = 1_000_000;
var clientSeed = Seed("harbor-client-session-v1");
var issuerSeed = Seed("harbor-issuer-session-v1");
var keySeed = Seed("harbor-issuer-key-v1");
if (args.Length == 1)
{
    RunRustRequests(args[0], issuerSeed, keySeed, maxAmount);
    return;
}
var secret = new CredentialIssuerSecretKey(new ChainRandom(keySeed));
var parameters = secret.ComputeCredentialIssuerParameters();
var client = new WabiSabiClient(parameters, new ChainRandom(clientSeed), maxAmount);
var issuer = new CredentialIssuer(secret, new ChainRandom(issuerSeed), maxAmount);

var zero = client.CreateRequestForZeroAmount();
var zeroResponse = issuer.HandleRequest(zero.CredentialsRequest);
var zeroCredentials = client.HandleResponse(zeroResponse, zero.CredentialsResponseValidation).ToArray();

var real = client.CreateRequest(new long[] { 500_000, 300_000 }, zeroCredentials, CancellationToken.None);
var realResponse = issuer.HandleRequest(real.CredentialsRequest);
var valueCredentials = client.HandleResponse(realResponse, real.CredentialsResponseValidation).ToArray();

var presentation = client.CreateRequest(valueCredentials, CancellationToken.None);
var presentationResponse = issuer.HandleRequest(presentation.CredentialsRequest);
if (presentation.CredentialsRequest.Requested.Any()
    || presentationResponse.IssuedCredentials.Any()
    || presentationResponse.Proofs.Any()
    || issuer.Balance != 0)
{
    throw new InvalidOperationException("pinned managed output-registration session failed");
}

var result = new
{
    Source = "WalletWasabi/NWabiSabi",
    Commit = "852affa5b8acc70a59617ad3ced0ea78aecfc947",
    MaxAmount = maxAmount,
    Seeds = new
    {
        Client = Convert.ToHexString(clientSeed),
        Issuer = Convert.ToHexString(issuerSeed),
        IssuerKey = Convert.ToHexString(keySeed),
    },
    IssuerParameters = new { Cw = Point(parameters.Cw), I = Point(parameters.I) },
    Zero = new { Request = Request(zero.CredentialsRequest), Response = Response(zeroResponse) },
    InputRegistration = new { Request = Request(real.CredentialsRequest), Response = Response(realResponse) },
    OutputRegistration = new { Request = Request(presentation.CredentialsRequest), Response = Response(presentationResponse) },
    FinalIssuerBalance = issuer.Balance,
};
Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));

static byte[] Seed(string label) => Sha256.HashData(Encoding.ASCII.GetBytes(label));
static string Point(GroupElement p) => Convert.ToHexString(p.ToBytes());
static string Scalar(Scalar s) => Convert.ToHexString(s.ToBytes());
static object Request(ICredentialsRequest request) => new
{
    Delta = request.Delta,
    Presented = request.Presented.Select(p => new
    {
        Ca = Point(p.Ca), Cx0 = Point(p.Cx0), Cx1 = Point(p.Cx1), CV = Point(p.CV), S = Point(p.S),
    }).ToArray(),
    Requested = request.Requested.Select(r => new
    {
        Ma = Point(r.Ma), BitCommitments = r.BitCommitments.Select(Point).ToArray(),
    }).ToArray(),
    Proofs = request.Proofs.Select(Proof).ToArray(),
};
static object Response(CredentialsResponse response) => new
{
    IssuedCredentials = response.IssuedCredentials.Select(c => new
    {
        T = Scalar(c.T), V = Point(c.V),
    }).ToArray(),
    Proofs = response.Proofs.Select(Proof).ToArray(),
};
static object Proof(Proof proof) => new
{
    PublicNonces = proof.PublicNonces.Select(Point).ToArray(),
    Responses = proof.Responses.Select(Scalar).ToArray(),
};

static void RunRustRequests(string path, byte[] issuerSeed, byte[] keySeed, long maxAmount)
{
    using var document = JsonDocument.Parse(File.ReadAllBytes(path));
    var secret = new CredentialIssuerSecretKey(new ChainRandom(keySeed));
    var issuer = new CredentialIssuer(secret, new ChainRandom(issuerSeed), maxAmount);
    var responses = new Dictionary<string, object>();
    var root = document.RootElement;
    foreach (var name in new[] { "Zero", "InputRegistration", "OutputRegistration" })
    {
        if (!root.TryGetProperty(name, out var requestJson))
            continue;
        var response = issuer.HandleRequest(ParseRequest(requestJson, (int)Math.Ceiling(Math.Log2(maxAmount))));
        responses[name] = new { Response = Response(response) };
    }
    var parameters = secret.ComputeCredentialIssuerParameters();
    var result = new
    {
        Source = "WalletWasabi/NWabiSabi managed issuer",
        Commit = "852affa5b8acc70a59617ad3ced0ea78aecfc947",
        MaxAmount = maxAmount,
        IssuerParameters = new { Cw = Point(parameters.Cw), I = Point(parameters.I) },
        Responses = responses,
        FinalIssuerBalance = issuer.Balance,
    };
    Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
}

static ICredentialsRequest ParseRequest(JsonElement json, int rangeWidth)
{
    var delta = json.GetProperty("Delta").GetInt64();
    var presented = json.GetProperty("Presented").EnumerateArray().Select(p => new CredentialPresentation(
        ParsePoint(p.GetProperty("Ca")), ParsePoint(p.GetProperty("Cx0")),
        ParsePoint(p.GetProperty("Cx1")), ParsePoint(p.GetProperty("CV")),
        ParsePoint(p.GetProperty("S")))).ToArray();
    var requested = json.GetProperty("Requested").EnumerateArray().Select(r => new IssuanceRequest(
        ParsePoint(r.GetProperty("Ma")),
        r.GetProperty("BitCommitments").EnumerateArray().Select(ParsePoint).ToArray())).ToArray();
    var proofs = json.GetProperty("Proofs").EnumerateArray().Select(p => new Proof(
        new GroupElementVector(p.GetProperty("PublicNonces").EnumerateArray().Select(ParsePoint)),
        new ScalarVector(p.GetProperty("Responses").EnumerateArray().Select(ParseScalar)))).ToArray();
    if (delta == 0 && presented.Length == 0 && requested.Length == 2
        && requested.All(r => !r.BitCommitments.Any()))
    {
        return new ZeroCredentialsRequest(requested, proofs);
    }
    if (requested.Length != 0 && requested.Any(r => r.BitCommitments.Count() != rangeWidth))
        throw new InvalidDataException("unexpected WabiSabi range proof width");
    return new RealCredentialsRequest(delta, presented, requested, proofs);
}

static GroupElement ParsePoint(JsonElement value) =>
    GroupElement.FromBytes(Convert.FromHexString(value.GetString() ?? throw new InvalidDataException("missing point")));

static Scalar ParseScalar(JsonElement value)
{
    var scalar = new Scalar(Convert.FromHexString(value.GetString() ?? throw new InvalidDataException("missing scalar")), out var overflow);
    if (overflow != 0)
        throw new InvalidDataException("noncanonical WabiSabi scalar");
    return scalar;
}

sealed class ChainRandom : WasabiRandom
{
    private byte[] _state;
    public ChainRandom(byte[] seed) => _state = Sha256.HashData(seed);
    public override void GetBytes(byte[] buffer) => GetBytes(buffer.AsSpan());
    public override void GetBytes(Span<byte> buffer)
    {
        var written = 0;
        while (written < buffer.Length)
        {
            _state = Sha256.HashData(_state);
            var count = Math.Min(32, buffer.Length - written);
            _state.AsSpan(0, count).CopyTo(buffer[written..]);
            written += count;
        }
    }
}
