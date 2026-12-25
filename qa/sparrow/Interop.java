// Test oracle only. Compile against the actual modules from Sparrow 2.5.7.
// No code or artifacts from this test are included in either product.
import com.sparrowwallet.drongo.*;
import com.sparrowwallet.drongo.psbt.PSBT;
import com.sparrowwallet.drongo.wallet.WalletNode;
import com.sparrowwallet.hummingbird.*;
import com.sparrowwallet.hummingbird.registry.*;
import com.sparrowwallet.hummingbird.registry.pathcomponent.*;
import com.sparrowwallet.sparrow.io.bbqr.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class Interop {
    private static Path dir;
    private static void require(boolean ok, String msg) {
        if(!ok) throw new AssertionError(msg);
    }
    private static String text(String id) throws Exception {return Files.readString(dir.resolve(id));}
    private static BBQRDecoder.Result bbqr(String id) throws Exception {
        var decoder=new BBQRDecoder();
        for (String part:Files.readAllLines(dir.resolve(id+".bbqr"))) decoder.receivePart(part);
        var result=decoder.getResult();
        require(result!=null && result.getResultType()==BBQRDecoder.ResultType.SUCCESS, "BBQr decoding");
        return result;
    }
    private static Object ur(String id) throws Exception {
        var decoder=new URDecoder();
        for (String part:Files.readAllLines(dir.resolve(id+".ur"))) decoder.receivePart(part);
        var result=decoder.getResult();
        require(result!=null && result.ur!=null, "UR decoding");
        return result.ur.decodeFromRegistry();
    }
    private static void encode(String id,RegistryItem obj) throws Exception {
        var enc=new UREncoder(obj.toUR(),74,10,0);
        List<String> parts=new ArrayList<>();
        for(int i=0;i<enc.getSeqLen();i++) parts.add(enc.nextPart().toUpperCase(Locale.ROOT));
        Files.write(dir.resolve("out-"+id+".ur"),parts);
    }
    private static void encode(String id,BBQRType type,byte[] data) throws Exception {
        var enc=new BBQREncoder(type,BBQREncoding.ZLIB,data,120,0);
        List<String> parts=new ArrayList<>();
        for(int i=0;i<enc.getNumParts();i++) parts.add(enc.nextPart());
        Files.write(dir.resolve("out-"+id+".bbqr"),parts);
    }
    private static CryptoHDKey export(OutputDescriptor descriptor,ExtendedKey xpub) {
        var derivation=descriptor.getKeyDerivation(xpub);
        List<PathComponent> path=new ArrayList<>();
        for(var child:derivation.getDerivation()) path.add(new IndexPathComponent(child.num(),child.isHardened()));
        var origin=new CryptoKeypath(path,HexFormat.of().parseHex(derivation.getMasterFingerprint()),path.size());
        var coin=new CryptoCoinInfo(0,Network.get()==Network.MAINNET?0:1);
        return new CryptoHDKey(false,xpub.getKey().getPubKey(),xpub.getKey().getChainCode(),coin,origin,null,xpub.getParentFingerprint(),"Sparrow QA",null);
    }
    public static void main(String[] args) throws Exception {
        dir=Path.of(args[0]);
        Network.set(Network.valueOf(text("network").toUpperCase(Locale.ROOT)));
        var decoded=bbqr("policy").toString();
        require(decoded.equals(text("policy")), "BBQr text");
        var descriptor=OutputDescriptor.getOutputDescriptor(decoded);
        require(descriptor.getMultisigThreshold()==2 && descriptor.getExtendedPublicKeys().size()==3, "2 of 3");
        descriptor.verifyStandardChildDerivations();
        var wallet=descriptor.toWallet();
        wallet.checkWallet();
        require(wallet.getAddress(new WalletNode(wallet,KeyPurpose.RECEIVE,0)).toString().equals(text("first")), "first receive");
        require(wallet.getAddress(new WalletNode(wallet,KeyPurpose.CHANGE,7)).toString().equals(text("change")), "change 7");
        var output=(CryptoOutput)ur("policy");
        var expr=List.of(ScriptExpression.WITNESS_SCRIPT_HASH,ScriptExpression.SORTED_MULTISIG);
        require(output.getScriptExpressions().equals(expr),"UR script");
        var multi=output.getMultiKey();
        require(multi.getThreshold()==2 && multi.getHdKeys().size()==3, "UR threshold");
        var imported=(CryptoHDKey)ur("key");
        var keys=new ArrayList<CryptoHDKey>();
        CryptoHDKey found=null;
        for(var x:descriptor.getExtendedPublicKeys()) {
            var key=export(descriptor,x);
            require(multi.getHdKeys().stream().anyMatch(k -> !k.isPrivateKey() &&
                Arrays.equals(k.getKey(),key.getKey()) && Arrays.equals(k.getChainCode(),key.getChainCode()) &&
                Arrays.equals(k.getParentFingerprint(),key.getParentFingerprint())), "key mismatch");
            if(Arrays.equals(imported.getKey(),key.getKey()))found=key;
            keys.add(key);
        }
        require(found!=null && !imported.isPrivateKey(), "cosigner");
        var bytes=Files.readAllBytes(dir.resolve("packet.psbt"));
        var signed=(CryptoPSBT)ur("packet");
        require(Arrays.equals(bytes,signed.getPsbt()), "raw PSBT bytes");
        var psbt=new PSBT(signed.getPsbt());
        var second=bbqr("packet").getPsbt();
        require(Arrays.equals(psbt.serialize(),second.serialize()), "parsed PSBT");
        encode("packet",new CryptoPSBT(psbt.serialize()));
        encode("packet",BBQRType.PSBT,second.serialize());
        encode("key",found);
        encode("policy",new CryptoOutput(expr,new MultiKey(2,null,keys)));
        encode("policy",BBQRType.UNICODE,descriptor.toString(true).getBytes(StandardCharsets.UTF_8));
        System.out.println("Sparrow verified the two receive/change addresses, cosigner, 2-of-3 policy and PSBT.");
    }
}
