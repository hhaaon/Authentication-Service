package com.hao.auth.service;

public class UnauthenticatedException
    extends RuntimeException{
    public UnauthenticatedException() {
        super("Authenticated required");
    }
}
