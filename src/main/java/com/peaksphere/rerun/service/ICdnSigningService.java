package com.peaksphere.rerun.service;

import org.springframework.stereotype.Service;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

public interface ICdnSigningService {
    String signCookie() throws NoSuchAlgorithmException, InvalidKeyException;
    String signUrl() throws NoSuchAlgorithmException, InvalidKeyException;
}
