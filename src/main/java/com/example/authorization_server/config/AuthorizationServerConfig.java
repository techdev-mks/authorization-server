package com.example.authorization_server.config;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import javax.sql.DataSource;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.jdbc.DataSourceBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

/**
 * ### **Security Configuration (`src/main/java/com/example/oauth2authserverdemo/SecurityConfig.java`)**
 */

 //update users set password='$2a$12$QZgYgPkI1jRv5TjMnk.57OP3eMQQTy/anzRk.Waa/wz3tE9tYpxH.';
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class AuthorizationServerConfig {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
        // Apply default OAuth2 authorization server configuration
        // This will expose the authorization, token, jwks, and other endpoints
        // org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
        //         http.getConfigurer(org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer.class);

        // http.apply(authorizationServerConfigurer);

        // // Configure OpenID Connect 1.0 and set the consent page
        // authorizationServerConfigurer
        //         .oidc(oidcCustomizer -> oidcCustomizer
        //                 .consentPage("/oauth2/consent") // This is the correct place for consentPage
        //         );

        // // Redirect unauthenticated requests to the custom login page
        // http
        //     .exceptionHandling(exceptions -> exceptions
        //         .authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/login"))
        //     );

        // OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
		// 	OAuth2AuthorizationServerConfigurer.authorizationServer();

        //     http
        //         .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
        //         .with(authorizationServerConfigurer, (authorizationServer) ->
        //             authorizationServer
        //                 .authorizationEndpoint(authorizationEndpoint ->
        //                     authorizationEndpoint
        //                         .authorizationRequestConverter(authorizationRequestConverter)   
        //                         .authorizationRequestConverters(authorizationRequestConvertersConsumer) 
        //                         .authenticationProvider(authenticationProvider) 
        //                         .authenticationProviders(authenticationProvidersConsumer)   
        //                         .authorizationResponseHandler(authorizationResponseHandler) 
        //                         .errorResponseHandler(errorResponseHandler) 
        //                         .consentPage("/oauth2/v1/authorize")    
        //                 )
        //         );
        //OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
				OAuth2AuthorizationServerConfigurer.authorizationServer();

		http
			.securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
			.with(authorizationServerConfigurer, (authorizationServer) ->
				authorizationServer
					.oidc(Customizer.withDefaults())	// Enable OpenID Connect 1.0
                    .authorizationEndpoint(authorizationEndpoint -> 
                        authorizationEndpoint
                            .consentPage("/oauth2/consent")    
                    )
			)
			.authorizeHttpRequests((authorize) ->
				authorize
					.anyRequest().authenticated()
			)
			// Redirect to the login page when not authenticated from the
			// authorization endpoint
			.exceptionHandling((exceptions) -> exceptions
				.defaultAuthenticationEntryPointFor(
					new LoginUrlAuthenticationEntryPoint("/login"),
					new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
				)
			);
        return http.build();
    }

    /**
     * Customizes the JWT (Access Token) claims based on the authenticated user's authorities.
     * This is where user roles are translated into OAuth2 scopes.
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
        return (context) -> {
            // Get the authenticated principal. It's guaranteed to be an Authentication object here.
            Authentication authentication = context.getPrincipal(); // Directly cast here

            // Check if the context is for an access token
            if (context.getTokenType().getValue().equals("access_token")) {

                // Get the user's granted authorities (roles)
                Set<String> authorities = authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .collect(Collectors.toSet());

                // Determine which scopes to include in the token based on user roles
                Set<String> scopesToAdd = new HashSet<>();

                // Map Spring Security roles to OAuth2 scopes
                if (authorities.contains("ROLE_USER")) {
                    scopesToAdd.add(OidcScopes.OPENID);
                    scopesToAdd.add(OidcScopes.PROFILE);
                    scopesToAdd.add("message.read");
                    scopesToAdd.add("student.read");
                }
                if (authorities.contains("ROLE_ADMIN")) {
                    scopesToAdd.add("message.write");
                    scopesToAdd.add("student.write");
                    scopesToAdd.add("admin");
                }

                // Filter the scopes that were requested by the client and consented to by the user,
                // also ensuring the authenticated user has the necessary role for that scope.
                Set<String> authorizedScopes = context.getAuthorizedScopes().stream()
                        .filter(scopesToAdd::contains) // Only include scopes the user's role allows
                        .collect(Collectors.toSet());

                // Add the filtered scopes to the JWT claims
                context.getClaims().claim("scope", String.join(" ", authorizedScopes));
                // You can also add other custom claims here, e.g., user ID, email from authentication.getName()
                // context.getClaims().claim("username", authentication.getName());
            }
        };
    }

    // @Bean
    // public RegisteredClientRepository registeredClientRepository(PasswordEncoder passwordEncoder) {
    //     RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
    //             .clientId("my-oauth-client") // The client ID that client applications will use
    //             .clientSecret(passwordEncoder.encode("secret")) // The client secret (encoded)
    //             .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC) // How client authenticates
    //             .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE) // Authorization Code Grant
    //             .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN) // Refresh Token Grant
    //             .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS) // Client Credentials Grant
    //             .redirectUri("http://localhost:8080/login/oauth2/code/my-oauth-client") // Redirect URI for the client app
    //             .scope(OidcScopes.OPENID) // OpenID Connect scope
    //             .scope(OidcScopes.PROFILE) // OpenID Connect profile scope
    //             .scope("message.read") // Custom scope
    //             .scope("message.write") // Custom scope
    //             .scope("student.read")   // Custom scope for Student Service
    //             .scope("student.write")  // Custom scope for Student Service
    //             .scope("admin")          // Example of an admin scope
    //             .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build()) // Require user consent
    //             .tokenSettings(TokenSettings.builder()
    //                     .accessTokenTimeToLive(Duration.ofMinutes(5)) // Access token validity
    //                     .refreshTokenTimeToLive(Duration.ofHours(24)) // Refresh token validity
    //                     .reuseRefreshTokens(false) // Do not reuse refresh tokens after use
    //                     .build())
    //             .build();

    //     return new InMemoryRegisteredClientRepository(registeredClient);
    // }

    //With DB
    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    // Define the OAuth2AuthorizationConsentService bean
    // @Bean
    // public OAuth2AuthorizationConsentService authorizationConsentService(RegisteredClientRepository registeredClientRepository) {
    //     // For production, consider a persistent store like JdbcOAuth2AuthorizationConsentService
    //     return new InMemoryOAuth2AuthorizationConsentService();
    // }

    //With DB
    @Bean
    public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbcTemplate, RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
    }

    //With DB
     @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(JdbcTemplate jdbcTemplate, RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, registeredClientRepository);
    }

    // CommandLineRunner to register a default client if it doesn't exist
    @Bean
    public CommandLineRunner initClients(RegisteredClientRepository registeredClientRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            String clientId = "my-oauth-client";
            RegisteredClient existingClient = registeredClientRepository.findByClientId(clientId);

            if (existingClient == null) {
                System.out.println("Registering default client: " + clientId);
                RegisteredClient newClient = RegisteredClient.withId(UUID.randomUUID().toString())
                        .clientId(clientId)
                        .clientSecret(passwordEncoder.encode("secret"))
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                        .redirectUri("http://localhost:8080/login/oauth2/code/my-oauth-client")
                        .scope(OidcScopes.OPENID)
                        .scope(OidcScopes.PROFILE)
                        .scope("message.read")
                        .scope("message.write")
                        .scope("student.read")
                        .scope("student.write")
                        .scope("admin")
                        .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build())
                        .tokenSettings(TokenSettings.builder()
                                .accessTokenTimeToLive(Duration.ofMinutes(5))
                                .refreshTokenTimeToLive(Duration.ofHours(24))
                                .reuseRefreshTokens(false)
                                .build())
                        .build();
                registeredClientRepository.save(newClient);
                System.out.println("Default client registered successfully.");
            } else {
                System.out.println("Default client already exists: " + clientId);
            }
        };
    }

    // Provides the JWK (JSON Web Key) Set for signing JWTs (access tokens)
    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        KeyPair keyPair = generateRsaKey();
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(UUID.randomUUID().toString())
                .build();
        JWKSet jwkSet = new JWKSet(rsaKey);
        return new ImmutableJWKSet<>(jwkSet);
    }

    // Helper method to generate an RSA KeyPair
    private static KeyPair generateRsaKey() {
        KeyPair keyPair;
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            keyPair = keyPairGenerator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
        return keyPair;
    }

    // Configures the Authorization Server's metadata endpoints
    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer("http://localhost:9000") // Issuer URL for the authorization server
                .build();
    }

    // @Bean
    // public DataSource dataSource() {
    //     // Spring Boot's DataSourceBuilder will pick up properties from application.properties
    //     // This ensures a DataSource bean is present in the context.
    //     return DataSourceBuilder.create().build();
    // }
    
}
