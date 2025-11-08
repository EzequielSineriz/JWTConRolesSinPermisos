package com.JwtSecurityConRolesSinPermisos.jwt.auth.controller;

public record AuthRequest(
        String email,
        String password
) {
}
