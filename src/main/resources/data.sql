-- Initial user data for Spring Security authentication
-- Passwords are bcrypt encoded: 'password' and 'admin'
INSERT INTO users (username, password, enabled) VALUES
    ('user', '{bcrypt}$2a$10$aXhyiUX2incAVeTnN85tueTYgUkqH/zV.f1/hD6W6p0bX3S0yQJ9S', TRUE), -- password
    ('admin', '{bcrypt}$2a$10$jdJGhzsiIqYFpjJiYWMl/eKDOd8vdyQis2aynmFN0dgJ53XvpzzwC', TRUE); -- admin

INSERT INTO authorities (username, authority) VALUES
    ('user', 'ROLE_USER'),
    ('admin', 'ROLE_USER'),
    ('admin', 'ROLE_ADMIN');