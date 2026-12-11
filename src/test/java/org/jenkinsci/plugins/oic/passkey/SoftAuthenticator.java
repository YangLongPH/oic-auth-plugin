package org.jenkinsci.plugins.oic.passkey;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/**
 * Minimal platform authenticator holding one discoverable ES256 credential, without attestation,
 * producing the JSON that webauthn.js sends to Jenkins.
 */
class SoftAuthenticator {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder D64 = Base64.getUrlDecoder();

    private final String origin;
    private final KeyPair keyPair;
    private final byte[] credentialId = new byte[16];
    private byte[] userHandle;
    int signCount;

    SoftAuthenticator(String origin) throws GeneralSecurityException {
        this.origin = origin;
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        keyPair = generator.generateKeyPair();
        new SecureRandom().nextBytes(credentialId);
    }

    /** Same credential, but the browser reports another origin. */
    SoftAuthenticator withOrigin(String otherOrigin) {
        return new SoftAuthenticator(this, otherOrigin);
    }

    private SoftAuthenticator(SoftAuthenticator other, String origin) {
        this.origin = origin;
        this.keyPair = other.keyPair;
        System.arraycopy(other.credentialId, 0, credentialId, 0, credentialId.length);
        this.userHandle = other.userHandle;
        this.signCount = other.signCount;
    }

    String credentialId() {
        return B64.encodeToString(credentialId);
    }

    /** {@code navigator.credentials.create()} */
    String create(String optionsJson) throws Exception {
        JsonNode publicKey = JSON.readTree(optionsJson).get("publicKey");
        String rpId = publicKey.get("rp").get("id").asText();
        userHandle = D64.decode(publicKey.get("user").get("id").asText());
        byte[] clientData =
                clientData("webauthn.create", publicKey.get("challenge").asText());

        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0x01 | 0x04 | 0x40); // user present, user verified, attested credential data
        authData.write(ByteBuffer.allocate(4).putInt(signCount).array());
        authData.write(new byte[16]); // AAGUID
        authData.write(
                ByteBuffer.allocate(2).putShort((short) credentialId.length).array());
        authData.write(credentialId);
        authData.write(coseKey());

        ByteArrayOutputStream attestation = new ByteArrayOutputStream();
        try (CBORGenerator cbor = new CBORFactory().createGenerator(attestation)) {
            cbor.writeStartObject();
            cbor.writeStringField("fmt", "none");
            cbor.writeFieldName("attStmt");
            cbor.writeStartObject();
            cbor.writeEndObject();
            cbor.writeFieldName("authData");
            cbor.writeBinary(authData.toByteArray());
            cbor.writeEndObject();
        }

        ObjectNode response = JSON.createObjectNode()
                .put("clientDataJSON", B64.encodeToString(clientData))
                .put("attestationObject", B64.encodeToString(attestation.toByteArray()));
        response.putArray("transports").add("internal");
        return credential(response);
    }

    /** {@code navigator.credentials.get()} */
    String get(String optionsJson) throws Exception {
        JsonNode publicKey = JSON.readTree(optionsJson).get("publicKey");
        String rpId = publicKey.get("rpId").asText();
        byte[] clientData =
                clientData("webauthn.get", publicKey.get("challenge").asText());
        signCount++;
        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0x01 | 0x04);
        authData.write(ByteBuffer.allocate(4).putInt(signCount).array());

        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(keyPair.getPrivate());
        signature.update(authData.toByteArray());
        signature.update(sha256(clientData));

        ObjectNode response = JSON.createObjectNode()
                .put("clientDataJSON", B64.encodeToString(clientData))
                .put("authenticatorData", B64.encodeToString(authData.toByteArray()))
                .put("signature", B64.encodeToString(signature.sign()))
                .put("userHandle", B64.encodeToString(userHandle));
        return credential(response);
    }

    private String credential(ObjectNode response) throws IOException {
        ObjectNode credential = JSON.createObjectNode()
                .put("type", "public-key")
                .put("id", credentialId())
                .put("rawId", credentialId());
        credential.set("response", response);
        credential.putObject("clientExtensionResults");
        return JSON.writeValueAsString(credential);
    }

    private byte[] clientData(String type, String challenge) throws IOException {
        ObjectNode clientData = JSON.createObjectNode()
                .put("type", type)
                .put("challenge", challenge)
                .put("origin", origin)
                .put("crossOrigin", false);
        return JSON.writeValueAsBytes(clientData);
    }

    private byte[] coseKey() throws IOException {
        ECPublicKey key = (ECPublicKey) keyPair.getPublic();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (CBORGenerator cbor = new CBORFactory().createGenerator(out)) {
            cbor.writeStartObject();
            cbor.writeFieldId(1); // kty: EC2
            cbor.writeNumber(2);
            cbor.writeFieldId(3); // alg: ES256
            cbor.writeNumber(-7);
            cbor.writeFieldId(-1); // crv: P-256
            cbor.writeNumber(1);
            cbor.writeFieldId(-2);
            cbor.writeBinary(unsigned(key.getW().getAffineX()));
            cbor.writeFieldId(-3);
            cbor.writeBinary(unsigned(key.getW().getAffineY()));
            cbor.writeEndObject();
        }
        return out.toByteArray();
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length == 32) {
            return bytes;
        }
        byte[] result = new byte[32];
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, result, 32 - length, length);
        return result;
    }

    private static byte[] sha256(byte[] data) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }
}
