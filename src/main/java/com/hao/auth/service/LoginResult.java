package com.hao.auth.service;

import com.hao.auth.domain.User;

public record LoginResult (
        User user,
        String rawSessionId,
        String rawCsrfToken
) {}
