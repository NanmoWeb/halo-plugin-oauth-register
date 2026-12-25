package run.halo.oauthregister.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import run.halo.oauthregister.config.OAuthRegisterSettings;

/**
 * 通用 OAuth 2.0 / OIDC 客户端：构建授权地址、服务端换取令牌、拉取用户信息。
 *
 * <p>端点、scope、令牌认证方式（client_secret_post / client_secret_basic）与用户信息字段映射
 * 均可在插件设置中配置，兼容 NM Account、Keycloak、Authentik、Logto 等标准服务端。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OAuthClientService {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(10))
        .build();

    /** OIDC discovery 结果缓存（10 分钟），避免每次登录都拉一次 well-known。 */
    private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);
    private final Map<String, CachedDiscovery> discoveryCache = new ConcurrentHashMap<>();

    /** 一次请求实际使用的端点集合。 */
    public record Endpoints(String authorize, String token, String userinfo) {
    }

    private record CachedDiscovery(Endpoints endpoints, Instant expiresAt) {
    }

    /** 解析三个端点：显式配置 >（可选）OIDC discovery > 默认路径。 */
    public Endpoints resolveEndpoints(OAuthRegisterSettings settings) {
        Endpoints discovered = null;
        boolean anyBlank = isBlank(settings.getAuthorizeUrl())
            || isBlank(settings.getTokenUrl())
            || isBlank(settings.getUserinfoUrl());
        if (settings.isAutoDiscoverySafely() && anyBlank) {
            discovered = fetchDiscoveryCached(settings.getAuthServerUrlSafely());
        }
        String authorize = settings.resolveEndpoint(
            pickRaw(settings.getAuthorizeUrl(), discovered == null ? null : discovered.authorize()),
            "/oauth/authorize");
        String token = settings.resolveEndpoint(
            pickRaw(settings.getTokenUrl(), discovered == null ? null : discovered.token()),
            "/oauth/token");
        String userinfo = settings.resolveEndpoint(
            pickRaw(settings.getUserinfoUrl(), discovered == null ? null : discovered.userinfo()),
            "/oauth/userinfo");
        return new Endpoints(authorize, token, userinfo);
    }

    /** 显式配置非空时用配置；否则用 discovery；都没有返回 null 走默认路径。 */
    private String pickRaw(String configured, String discovered) {
        if (!isBlank(configured)) {
            return configured;
        }
        return discovered;
    }

    /** 构建授权端点 URL（含 response_type=code / client_id / redirect_uri / scope / state）。 */
    public String buildAuthorizeUrl(OAuthRegisterSettings settings, String state,
        String redirectUri) {
        String authorize = resolveEndpoints(settings).authorize();
        StringBuilder url = new StringBuilder(authorize)
            .append(authorize.contains("?") ? "&" : "?")
            .append("response_type=code")
            .append("&client_id=").append(encode(settings.getClientIdSafely()))
            .append("&redirect_uri=").append(encode(redirectUri));
        String scope = settings.getScopeSafely();
        if (!isBlank(scope)) {
            url.append("&scope=").append(encode(scope));
        }
        url.append("&state=").append(encode(state));
        return url.toString();
    }

    /** 用授权码换取 access_token 并拉取 userinfo，返回用户身份。 */
    public Mono<OAuthTicketService.AccountIdentity> verify(OAuthRegisterSettings settings,
        String code, String redirectUri) {
        return Mono.fromCallable(() -> doVerify(settings, code, redirectUri))
            .subscribeOn(Schedulers.boundedElastic());
    }

    private OAuthTicketService.AccountIdentity doVerify(OAuthRegisterSettings settings,
        String code, String redirectUri) {
        try {
            Endpoints endpoints = resolveEndpoints(settings);

            // 1. 用授权码换令牌（支持 client_secret_post / client_secret_basic）
            String form = "grant_type=authorization_code"
                + "&code=" + encode(code)
                + "&client_id=" + encode(settings.getClientIdSafely())
                + (settings.isTokenAuthBasic() ? ""
                    : "&client_secret=" + encode(settings.getClientSecretSafely()))
                + "&redirect_uri=" + encode(redirectUri);

            HttpRequest.Builder tokenBuilder = HttpRequest.newBuilder()
                .uri(URI.create(endpoints.token()))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json");
            if (settings.isTokenAuthBasic()) {
                // RFC 6749 §2.3.1：client_id 与 client_secret 先做 form-urlencoded 再拼 Basic
                String credentials = encode(settings.getClientIdSafely())
                    + ":" + encode(settings.getClientSecretSafely());
                tokenBuilder.header("Authorization", "Basic " + Base64.getEncoder()
                    .encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
            }
            HttpResponse<String> tokenResponse = HTTP.send(
                tokenBuilder.POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
            if (tokenResponse.statusCode() != 200) {
                log.warn("OAuth token 交换失败: url={} status={} body={}",
                    endpoints.token(), tokenResponse.statusCode(), tokenResponse.body());
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    "OAuth 令牌交换失败，请稍后重试");
            }
            JsonNode tokenJson = MAPPER.readTree(tokenResponse.body());
            String accessToken = tokenJson.path("access_token").asText(null);
            if (isBlank(accessToken)) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "OAuth 响应缺少 access_token");
            }

            // 2. 拉取用户信息
            HttpRequest userRequest = HttpRequest.newBuilder()
                .uri(URI.create(endpoints.userinfo()))
                .timeout(Duration.ofSeconds(15))
                .header("Authorization", "Bearer " + accessToken)
                .header("Accept", "application/json")
                .GET()
                .build();
            HttpResponse<String> userResponse =
                HTTP.send(userRequest, HttpResponse.BodyHandlers.ofString());
            if (userResponse.statusCode() != 200) {
                log.warn("OAuth 用户信息获取失败: url={} status={}", endpoints.userinfo(),
                    userResponse.statusCode());
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "OAuth 用户信息获取失败");
            }
            JsonNode user = MAPPER.readTree(userResponse.body());

            // 3. 按可配置字段链提取身份（兼容 NM Account 的 id/username/real_name 与 OIDC 的 sub/preferred_username/name）
            String userId = textByChain(user, settings.getUserIdFieldChain());
            String username = textByChain(user, settings.getUsernameFieldChain());
            String realName = textByChain(user, settings.getRealNameFieldChain());
            if (isBlank(username)) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    "OAuth 用户信息缺少用户名字段（当前配置字段链："
                        + String.join(",", settings.getUsernameFieldChain()) + "）");
            }
            return new OAuthTicketService.AccountIdentity(userId, username, realName);
        } catch (ResponseStatusException ex) {
            throw ex;
        } catch (Exception ex) {
            log.error("OAuth 验证流程异常", ex);
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                "连接账号站失败，请稍后重试");
        }
    }

    /** 按字段链依次取值，支持 a.b 嵌套路径与数字/字符串节点。 */
    private String textByChain(JsonNode root, List<String> fields) {
        for (String field : fields) {
            JsonNode cur = root;
            for (String part : field.split("\\.")) {
                if (cur == null || !cur.isObject()) {
                    cur = null;
                    break;
                }
                cur = cur.get(part);
            }
            if (cur != null && !cur.isNull() && !cur.isMissingNode()) {
                String value = cur.isValueNode() ? cur.asText() : null;
                if (!isBlank(value)) {
                    return value.trim();
                }
            }
        }
        return null;
    }

    /** 从 {authServerUrl}/.well-known/openid-configuration 拉取端点（带 10 分钟缓存）。 */
    private Endpoints fetchDiscoveryCached(String issuer) {
        if (issuer == null) {
            return null;
        }
        CachedDiscovery cached = discoveryCache.get(issuer);
        if (cached != null && cached.expiresAt().isAfter(Instant.now())) {
            return cached.endpoints();
        }
        try {
            String url = issuer.endsWith("/")
                ? issuer + ".well-known/openid-configuration"
                : issuer + "/.well-known/openid-configuration";
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(8))
                .header("Accept", "application/json")
                .GET()
                .build();
            HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 200) {
                JsonNode node = MAPPER.readTree(response.body());
                Endpoints endpoints = new Endpoints(
                    node.path("authorization_endpoint").asText(null),
                    node.path("token_endpoint").asText(null),
                    node.path("userinfo_endpoint").asText(null));
                discoveryCache.put(issuer, new CachedDiscovery(endpoints,
                    Instant.now().plus(DISCOVERY_TTL)));
                log.info("[oauth-register] OIDC discovery 成功: {}", issuer);
                return endpoints;
            }
            log.warn("[oauth-register] OIDC discovery 返回 {}，回退默认端点", response.statusCode());
        } catch (Exception ex) {
            log.warn("[oauth-register] OIDC discovery 失败（{}），回退默认端点", ex.getMessage());
        }
        return null;
    }

    /** 取当前请求的对外访问地址（scheme://host[:port]），供动态回跳使用。 */
    public String resolveSiteRoot(ServerWebExchange exchange) {
        var request = exchange.getRequest();
        String forwardedProto = request.getHeaders().getFirst("X-Forwarded-Proto");
        String forwardedHost = request.getHeaders().getFirst("X-Forwarded-Host");
        String scheme = forwardedProto != null ? forwardedProto
            : String.valueOf(request.getURI().getScheme());
        String host = forwardedHost != null ? forwardedHost
            : (request.getHeaders().getFirst("Host") != null
                ? request.getHeaders().getFirst("Host")
                : request.getURI().getAuthority());
        return scheme + "://" + host;
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
