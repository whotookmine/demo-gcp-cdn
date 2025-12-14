package com.peaksphere.rerun.service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;

@Service
public class CdnSigningService implements ICdnSigningService {

    private final String urlPrefix = "https://api.mojo-muse.com/output/";

    private final String keyName = "cdn-key";

    private final String keyValue = "MD-yB1z_qU5MUuhR1D0sWQ==";

    private final long durationSeconds = 7200;

    @Override
    public String signCookie() throws NoSuchAlgorithmException, InvalidKeyException {
        byte[] keyBytes = Base64.getUrlDecoder().decode(keyValue);
        return signCookie(urlPrefix, keyBytes, keyName, durationSeconds);
    }

    @Override
    public String signUrl() throws NoSuchAlgorithmException, InvalidKeyException {
        String url = "https://api.mojo-muse.com/output/shorts/test/ipad/hd.mp4";
        Date expiredDate = new Date(Instant.now().plus(durationSeconds, ChronoUnit.SECONDS).toEpochMilli());
        byte[] keyBytes = Base64.getUrlDecoder().decode(keyValue);
        return SignedUrls.signUrl(url, keyBytes, keyName, expiredDate);
    }

    private String signCookie(String urlPrefix, byte[] key, String keyName,
                                    long expirationTime)
            throws InvalidKeyException, NoSuchAlgorithmException {

        try {
            URL validatedUrlPrefix = new URL(urlPrefix);
            if (!validatedUrlPrefix.getProtocol().startsWith("http")) {
                throw new IllegalArgumentException(
                        "urlPrefix must start with either http:// or https://: " + urlPrefix);
            }
            if (validatedUrlPrefix.getQuery() != null) {
                throw new IllegalArgumentException("urlPrefix must not include query params: " + urlPrefix);
            }
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException(
                    "urlPrefix malformed: " + urlPrefix);
        }

        String encodedUrlPrefix = Base64.getUrlEncoder().encodeToString(urlPrefix.getBytes(
                StandardCharsets.UTF_8));
        String policyToSign = String.format("URLPrefix=%s:Expires=%d:KeyName=%s", encodedUrlPrefix,
                expirationTime, keyName);

        String signature = getSignatureForUrl(key, policyToSign);
        return String.format("Cloud-CDN-Cookie=%s:Signature=%s", policyToSign, signature);
    }

    private static String getSignatureForUrl(byte[] privateKey, String input)
            throws InvalidKeyException, NoSuchAlgorithmException {

        final String algorithm = "HmacSHA1";
        final int offset = 0;
        Key key = new SecretKeySpec(privateKey, offset, privateKey.length, algorithm);
        Mac mac = Mac.getInstance(algorithm);
        mac.init(key);
        return Base64.getUrlEncoder()
                .encodeToString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
    }

}

/** Samples to create a signed URL for a Cloud CDN endpoint */
class SignedUrls {

    /**
     * Creates a signed URL for a Cloud CDN endpoint with the given key
     * URL must start with http:// or https://, and must contain a forward
     * slash (/) after the hostname.
     *
     * @param url            the Cloud CDN endpoint to sign
     * @param key            url signing key uploaded to the backend service/bucket, as a 16-byte array
     * @param keyName        the name of the signing key added to the back end bucket or service
     * @param expirationTime the date that the signed URL expires
     * @return a properly formatted signed URL
     * @throws InvalidKeyException      when there is an error generating the signature for the input key
     * @throws NoSuchAlgorithmException when HmacSHA1 algorithm is not available in the environment
     */
    public static String signUrl(String url,
                                 byte[] key,
                                 String keyName,
                                 Date expirationTime)
            throws InvalidKeyException, NoSuchAlgorithmException {

        final long unixTime = expirationTime.getTime() / 1000;

        String urlToSign = url
                + (url.contains("?") ? "&" : "?")
                + "Expires=" + unixTime
                + "&KeyName=" + keyName;

        String encoded = SignedUrls.getSignature(key, urlToSign);
        return urlToSign + "&Signature=" + encoded;
    }

    public static String getSignature(byte[] privateKey, String input)
            throws InvalidKeyException, NoSuchAlgorithmException {

        final String algorithm = "HmacSHA1";
        final int offset = 0;
        Key key = new SecretKeySpec(privateKey, offset, privateKey.length, algorithm);
        Mac mac = Mac.getInstance(algorithm);
        mac.init(key);
        return Base64.getUrlEncoder().encodeToString(mac.doFinal(input.getBytes()));
    }
}