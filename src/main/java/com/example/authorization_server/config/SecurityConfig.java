package com.example.authorization_server.config;

import javax.sql.DataSource;

import org.springframework.boot.autoconfigure.security.servlet.PathRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer.FrameOptionsConfig;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;

/**
 * ### **Security Configuration (`src/main/java/com/example/oauth2authserverdemo/SecurityConfig.java`)**
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    // This bean is for the general application security, handling /login, /consent, /messages, etc.
    @Bean
    @Order(2) // This filter chain should be processed after the authorization server's
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        // MvcRequestMatcher for /h2-console/** paths

        http
            .authorizeHttpRequests(authorize -> authorize
                // Allow access to custom login, consent, error pages, and the /messages endpoint (for demo)
                .requestMatchers("/login", "/oauth2/consent", "/error", "/messages").permitAll()
                // Permit access to H2 console paths using the recommended PathRequest.toH2Console()
                .requestMatchers(PathRequest.toH2Console()).permitAll() // <-- RECOMMENDED H2 CONSOLE ACCESS
                .anyRequest().authenticated() // All other requests require authentication
            )
            .formLogin(formLogin -> formLogin
                .loginPage("/login") // Use a custom login page
                .permitAll() // Allow everyone to access the login page
            )
            .logout(logout -> logout
                .logoutSuccessUrl("/login?logout") // Redirect to login page with logout message
                .permitAll()
            )
            // CRITICAL: Disable CSRF for H2 console paths
            // PathRequest.toH2Console() implicitly handles CSRF ignoring for its matched path
            .csrf(csrf -> csrf
                .ignoringRequestMatchers(PathRequest.toH2Console()) // <-- CSRF ignoring for H2 Console
            )
            // CRITICAL: Disable X-Frame-Options for H2 console (if it's not working otherwise)
            .headers(headers -> headers
                .frameOptions(FrameOptionsConfig::disable) // Allow frames from any origin (needed for H2 console)
                // WARNING: Disabling frameOptions globally is a security risk in production for actual web pages.
                // For a dev tool like H2 console, it's generally acceptable.
            );
        return http.build();
    }

    // In-memory UserDetailsService for demonstration purposes
    // In a real application, this would be replaced with a database-backed UserDetailsService
    // @Bean
    // public UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
    //     UserDetails user = User.withUsername("user")
    //             .password(passwordEncoder.encode("password"))
    //             .roles("USER")
    //             .build();
    //     UserDetails admin = User.withUsername("admin")
    //             .password(passwordEncoder.encode("admin"))
    //             .roles("ADMIN", "USER")
    //             .build();
    //     return new InMemoryUserDetailsManager(user, admin);
    // }

    @Bean
    public UserDetailsService userDetailsService(DataSource dataSource) {
        JdbcUserDetailsManager jdbcUserDetailsManager = new JdbcUserDetailsManager(dataSource);
        // If you need to, you can set the password encoder here.
        // It's already configured globally by the passwordEncoder() bean.
        return jdbcUserDetailsManager;
    }

    //NJA4CPoUdZGmt2omwRWtS9IuNJatoCXzlbL-i6SZWCkZx3UPZwZhLzV901KTfCGI3P44yDEa2bfdMVZnwnVIvp27FXkIczFQ8V9ls8APFQUXhNEkP6GtA8QaFER97p_W

    // Password Encoder
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
