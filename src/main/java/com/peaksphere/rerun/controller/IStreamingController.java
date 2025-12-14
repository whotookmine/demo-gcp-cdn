package com.peaksphere.rerun.controller;

import com.peaksphere.rerun.model.SignedUrlResponse;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Map;

public interface IStreamingController {

    ResponseEntity<Map<String,String>> getSigningCookie(HttpServletResponse response) throws NoSuchAlgorithmException, InvalidKeyException;

    ResponseEntity<SignedUrlResponse> getSigningUrl() throws NoSuchAlgorithmException, InvalidKeyException;
}
