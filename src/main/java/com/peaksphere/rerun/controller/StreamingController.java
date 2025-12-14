package com.peaksphere.rerun.controller;

import com.peaksphere.rerun.model.SignedUrlResponse;
import com.peaksphere.rerun.service.ICdnSigningService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Map;

@RestController
@CrossOrigin(origins = "http://localhost:3000", allowCredentials = "true")
public class StreamingController implements IStreamingController {
    private final ICdnSigningService cdnSigningService;

    public StreamingController(ICdnSigningService cdnSigningService) {
        this.cdnSigningService = cdnSigningService;
    }

    @Override
    @GetMapping("/get-signed-cookie")
    public ResponseEntity<Map<String, String>> getSigningCookie(HttpServletResponse response) throws NoSuchAlgorithmException, InvalidKeyException {
        String cookieValue = cdnSigningService.signCookie();

        // Create the cookie. Google Cloud CDN looks for a cookie named "Cloud-CDN-Cookie".
        Cookie cdnCookie = new Cookie("Cloud-CDN-Cookie", cookieValue);
        cdnCookie.setDomain("mojo-muse.com");
        cdnCookie.setPath("/output/");
        //TODO uncomment on prod
        cdnCookie.setHttpOnly(true); // Recommended for security
         cdnCookie.setSecure(true); // Uncomment in production (for HTTPS)

        response.addCookie(cdnCookie);

        return ResponseEntity.ok().body(Map.of("cookie", cookieValue));
    }

    @Override
    @GetMapping("/get-signed-url")
    public ResponseEntity<SignedUrlResponse> getSigningUrl() throws NoSuchAlgorithmException, InvalidKeyException {
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .body(new SignedUrlResponse(cdnSigningService.signUrl()));
    }
}
