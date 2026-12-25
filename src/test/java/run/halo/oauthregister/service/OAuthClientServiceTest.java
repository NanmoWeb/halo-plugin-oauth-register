package run.halo.oauthregister.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import run.halo.oauthregister.config.OAuthRegisterSettings;
import run.halo.oauthregister.service.OAuthTicketService.AccountIdentity;

class OAuthClientServiceTest {

    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private String startServer(Map<String, String> routes) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        routes.forEach((path, response) -> server.createContext(path, exchange -> {
            byte[] body = response.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        }));
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private Map<String, String> formParams(String query) {
        Map<String, String> map = new HashMap<>();
        if (query == null) {
            return map;
        }
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            map.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return map;
    }

    @Test
    void defaultSettingsShouldKeepNmAccountBehavior() {
        OAuthRegisterSettings settings = new OAuthRegisterSettings();
        settings.setClientId("halo");
        settings.setAuthServerUrl("https://user.nmkangaroo.top/");
        OAuthClientService client = new OAuthClientService();

        String url = client.buildAuthorizeUrl(settings, "st 1", "https://blog.example.com/cb");
        assertTrue(url.startsWith("https://user.nmkangaroo.top/oauth/authorize?"));
        Map<String, String> params = formParams(URI.create(url).getRawQuery());
        assertEquals("read", params.get("scope"));
        assertEquals("halo", params.get("client_id"));
        assertEquals("st 1", params.get("state"));
    }

    @Test
    void customEndpointsBasicAuthAndOidcClaimsShouldWork() throws Exception {
        AtomicReference<String> capturedAuthHeader = new AtomicReference<>();
        AtomicReference<String> capturedBody = new AtomicReference<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/custom/token", exchange -> {
            capturedAuthHeader.set(exchange.getRequestHeaders().getFirst("Authorization"));
            capturedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = "{\"access_token\":\"tok-1\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/custom/userinfo", exchange -> {
            byte[] body = ("{\"sub\":\"oidc-sub-123\",\"preferred_username\":\"alice\",\"name\":\"Alice L\"}")
                .getBytes(StandardCharsets.UTF_8);
            assertEquals("Bearer tok-1", exchange.getRequestHeaders().getFirst("Authorization"));
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });

        OAuthRegisterSettings settings = new OAuthRegisterSettings();
        settings.setAuthServerUrl(base);
        settings.setAuthorizeUrl("/custom/authorize");
        settings.setTokenUrl("/custom/token");
        settings.setUserinfoUrl(base + "/custom/userinfo");
        settings.setScope("openid profile");
        settings.setTokenAuthMethod("client_secret_basic");
        settings.setClientId("my-client");
        settings.setClientSecret("secret with space");
        settings.setUserIdField("sub");
        settings.setUsernameField("preferred_username");
        settings.setRealNameField("name");

        OAuthClientService client = new OAuthClientService();
        String authUrl = client.buildAuthorizeUrl(settings, "s1", "https://blog/cb");
        assertTrue(authUrl.startsWith(base + "/custom/authorize?"));
        assertEquals("openid profile", formParams(URI.create(authUrl).getRawQuery()).get("scope"));

        AccountIdentity identity = client.verify(settings, "code1", "https://blog/cb").block(Duration.ofSeconds(10));
        assertEquals("oidc-sub-123", identity.userId());
        assertEquals("alice", identity.username());
        assertEquals("Alice L", identity.realName());

        String expectedBasic = "Basic " + Base64.getEncoder().encodeToString(
            "my-client:secret+with+space".getBytes(StandardCharsets.UTF_8));
        assertEquals(expectedBasic, capturedAuthHeader.get());
        assertFalse(capturedBody.get().contains("client_secret="));
    }

    @Test
    void discoveryShouldResolveEndpointsWhenNotExplicitlyConfigured() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String discoveredBase = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/.well-known/openid-configuration", exchange -> {
            byte[] body = ("{\"authorization_endpoint\":\"" + discoveredBase + "/auth\","
                + "\"token_endpoint\":\"" + discoveredBase + "/token\","
                + "\"userinfo_endpoint\":\"" + discoveredBase + "/me\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();

        OAuthRegisterSettings settings = new OAuthRegisterSettings();
        settings.setAuthServerUrl(discoveredBase);
        settings.setAutoDiscovery(true);

        OAuthClientService client = new OAuthClientService();
        OAuthClientService.Endpoints endpoints = client.resolveEndpoints(settings);
        assertEquals(discoveredBase + "/auth", endpoints.authorize());
        assertEquals(discoveredBase + "/token", endpoints.token());
        assertEquals(discoveredBase + "/me", endpoints.userinfo());

        // 显式配置优先于 discovery
        settings.setTokenUrl("https://other.example.com/token");
        assertEquals("https://other.example.com/token", client.resolveEndpoints(settings).token());
    }

    @Test
    void realNameChainEmptyMeansNotExtracted() {
        OAuthRegisterSettings settings = new OAuthRegisterSettings();
        settings.setRealNameField("");
        assertTrue(settings.getRealNameFieldChain().isEmpty());
        settings.setRealNameField(null);
        assertFalse(settings.getRealNameFieldChain().isEmpty());
    }
}
