package run.halo.oauthregister.filter;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import run.halo.app.security.AdditionalWebFilter;
import reactor.core.publisher.Mono;
import run.halo.app.extension.ConfigMap;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.oauthregister.config.OAuthRegisterSettings;
import run.halo.oauthregister.service.OAuthBindingService;
import run.halo.oauthregister.service.OAuthClientService;
import run.halo.oauthregister.service.PendingBindService;

/**
 * 用户中心（/uc）里的「账号站绑定」页签与配套接口。
 *
 * <p>安全口径：</p>
 * <ul>
 *   <li>一律以<b>服务端会话</b>判定当前用户，接口不接收任何 userId / username 参数，
 *       前端传入的用户标识不会被信任；</li>
 *   <li>未登录直接 302 到 /login（页面）或 401（接口）；</li>
 *   <li>绑定流程只在服务端记住「谁在绑定」（{@link PendingBindService}），
 *       OAuth 回调时用一次性 token 反查并与当前会话比对，杜绝把绑定写到别人账号上；</li>
 *   <li>已绑定时页面不渲染绑定入口，接口层也会因重复绑定被拒绝。</li>
 * </ul>
 */
@Slf4j
@Component
public class UcBindingFilter implements AdditionalWebFilter {

    /** 页面路径（用户中心子页面）。 */
    public static final String PAGE_PATH = "/apis/oauth-register.api.halo.run/v1alpha1/binding/page";
    /** 只读接口：当前登录用户的绑定状态。 */
    public static final String API_PATH = "/apis/oauth-register.api.halo.run/v1alpha1/binding/me";
    /** 发起绑定的入口。 */
    public static final String START_PATH = "/oauth-bind";
    /** 解绑入口（用户中心「解绑」按钮指向这里）。 */
    public static final String UNBIND_PATH = "/oauth-unbind";
    /** 绑定结果提示页。 */
    public static final String RESULT_PATH = "/apis/oauth-register.api.halo.run/v1alpha1/binding/result";

    private static final String CONFIG_MAP_NAME = "oauth-register-config";
    /** Halo（Spring Security）把认证对象存在 WebSession 的这个属性里。 */
    private static final String SPRING_SECURITY_CONTEXT_ATTR = "SPRING_SECURITY_CONTEXT";

    private final ReactiveExtensionClient client;
    private final OAuthBindingService bindingService;
    private final OAuthClientService oauthClient;
    private final PendingBindService pendingBindService;

    public UcBindingFilter(ReactiveExtensionClient client, OAuthBindingService bindingService,
        OAuthClientService oauthClient, PendingBindService pendingBindService) {
        this.client = client;
        this.bindingService = bindingService;
        this.oauthClient = oauthClient;
        this.pendingBindService = pendingBindService;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        boolean isPage = PAGE_PATH.equals(path) || (PAGE_PATH + "/").equals(path);
        boolean isApi = API_PATH.equals(path);
        boolean isStart = START_PATH.equals(path);
        boolean isUnbind = UNBIND_PATH.equals(path);
        boolean isResult = RESULT_PATH.equals(path);
        if (!isPage && !isApi && !isStart && !isResult && !isUnbind) {
            return chain.filter(exchange);
        }
        if (exchange.getRequest().getMethod() != HttpMethod.GET) {
            return chain.filter(exchange);
        }

        return currentUsername(exchange)
            .flatMap(user -> {
            // 未登录：页面跳登录，接口返回 401
            if (user.isEmpty()) {
                if (isApi) {
                    return json(exchange, HttpStatus.UNAUTHORIZED,
                        Map.of("error", "未登录", "bound", false));
                }
                if (isStart) {
                    return redirect(exchange, "/login?authentication_required");
                }
                return redirect(exchange, "/login?authentication_required");
            }
            String username = user.get();
            if (isApi) {
                return handleStatusApi(exchange, username);
            }
            if (isStart) {
                return handleStart(exchange, username);
            }
            if (isUnbind) {
                return handleUnbind(exchange, username);
            }
            if (isResult) {
                return renderResult(exchange);
            }
            return renderPage(exchange, username);
        });
    }

    /* ---------------- 接口 ---------------- */

    private Mono<Void> handleStatusApi(ServerWebExchange exchange, String username) {
        return bindingService.findByHaloUsername(username)
            .map(binding -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("bound", true);
                body.put("haloUsername", username);
                body.put("oauthUsername", binding.getSpec().getOauthUsername());
                body.put("realName", binding.getSpec().getRealName());
                body.put("boundAt", binding.getSpec().getBoundAt() == null ? null
                    : binding.getSpec().getBoundAt().toString());
                return body;
            })
            .defaultIfEmpty(new LinkedHashMap<>(Map.of("bound", false, "haloUsername", username)))
            .flatMap(body -> json(exchange, HttpStatus.OK, body))
            .onErrorResume(ex -> {
                log.warn("[oauth-register] 查询绑定状态失败: {}", ex.getMessage());
                return json(exchange, HttpStatus.INTERNAL_SERVER_ERROR,
                    Map.of("error", "查询失败，请稍后重试", "bound", false));
            });
    }

    /* ---------------- 发起绑定 ---------------- */

    private Mono<Void> handleStart(ServerWebExchange exchange, String username) {
        // 已在其它处绑定过：直接拒绝，不再发起 OAuth
        return bindingService.findByHaloUsername(username)
            .flatMap(bound -> redirect(exchange,
                RESULT_PATH + "?error=" + enc("当前博客账号已绑定账号站账号「"
                    + bound.getSpec().getOauthUsername() + "」，如需更换请先联系管理员解除绑定")))
            .switchIfEmpty(Mono.defer(() -> {
                String token = pendingBindService.create(username);
                String state = Base64Url.encode("bind|" + token)
                    + "." + Long.toHexString(System.currentTimeMillis());
                return settings().flatMap(settings -> {
                    if (!settings.isConfigured()) {
                        return redirect(exchange,
                            RESULT_PATH + "?error=" + enc("插件尚未配置账号站 OAuth 参数"));
                    }
                    String redirectUri = oauthClient.resolveSiteRoot(exchange)
                        + OAuthRegisterSettings.CALLBACK_PATH;
                    String authorizeUrl = oauthClient.buildAuthorizeUrl(settings, state, redirectUri);
                    log.info("[oauth-register] 用户 {} 发起账号站绑定，跳转授权", username);
                    return redirect(exchange, authorizeUrl);
                });
            }));
    }

    /** 解绑：只允许解除<b>当前会话用户</b>自己的绑定。 */
    private Mono<Void> handleUnbind(ServerWebExchange exchange, String username) {
        return bindingService.findByHaloUsername(username)
            .flatMap(bound -> bindingService.unbind(username)
                .then(redirect(exchange, "/uc/profile?unbound=1")))
            .switchIfEmpty(Mono.defer(() -> redirect(exchange, "/uc/profile?unbound=0")))
            .onErrorResume(ex -> {
                log.warn("[oauth-register] 解绑失败: {}", ex.getMessage());
                return redirect(exchange, "/uc/profile?unbound=0");
            });
    }

    /* ---------------- 页面 ---------------- */

    private Mono<Void> renderPage(ServerWebExchange exchange, String username) {
        String flash = exchange.getRequest().getQueryParams().getFirst("msg");
        return bindingService.findByHaloUsername(username)
            .map(Optional::of)
            .defaultIfEmpty(Optional.empty())
            .flatMap(found -> {
                String body = found.map(binding -> boundCard(binding.getSpec().getOauthUsername(),
                        binding.getSpec().getRealName(),
                        binding.getSpec().getBoundAt() == null ? "-"
                            : binding.getSpec().getBoundAt().toString()))
                    .orElseGet(this::unboundCard);
                return html(exchange, pageTemplate(body, flash));
            });
    }

    private Mono<Void> renderResult(ServerWebExchange exchange) {
        String error = exchange.getRequest().getQueryParams().getFirst("error");
        String message = error == null || error.isBlank() ? "操作未完成，请重试" : error;
        String body = """
            <div class="status bad">
              <div class="dot"></div>
              <div>
                <div class="title">绑定未完成</div>
                <div class="desc">%s</div>
              </div>
            </div>
            <div class="actions"><a class="btn ghost" href="">返回账号站绑定</a></div>
            """.formatted(escapeHtml(message));
        return html(exchange, pageTemplate(body, null));
    }

    private String boundCard(String oauthUsername, String realName, String boundAt) {
        String name = realName == null || realName.isBlank() ? "" : "（" + escapeHtml(realName) + "）";
        return """
            <div class="status ok">
              <div class="dot"></div>
              <div>
                <div class="title">已绑定账号站账号</div>
                <div class="desc"><b>%s</b>%s</div>
                <div class="meta">绑定时间：%s</div>
              </div>
            </div>
            <p class="hint">当前博客账号已与上述账号站账号绑定，无需再次绑定。
            如需更换绑定，请先联系管理员解除原有绑定。</p>
            """.formatted(escapeHtml(oauthUsername), name, escapeHtml(boundAt));
    }

    private String unboundCard() {
        return """
            <div class="status warn">
              <div class="dot"></div>
              <div>
                <div class="title">尚未绑定账号站账号</div>
                <div class="desc">绑定后可使用「用 NM Account 登录」直接进入本账号。</div>
              </div>
            </div>
            <div class="actions">
              <a class="btn" href="/oauth-bind">立即绑定</a>
            </div>
            <p class="hint">点击后会跳转到账号站完成登录与授权，授权结果只会绑定到<b>当前登录的博客账号</b>。</p>
            """;
    }

    private String pageTemplate(String body, String flash) {
        String flashHtml = flash == null || flash.isBlank() ? ""
            : "<div class=\"flash\">" + escapeHtml(flash) + "</div>";
        return """
            <!DOCTYPE html>
            <html lang="zh-CN">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>用户中心 · 账号站绑定</title>
            <style>
              * { box-sizing: border-box; }
              body { margin:0; background:#f5f6f8; color:#1f2329;
                     font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",
                       "Microsoft YaHei",sans-serif; }
              .wrap { max-width: 720px; margin: 0 auto; padding: 40px 20px 60px; }
              .tabs { display:flex; gap:8px; margin-bottom:18px; }
              .tab { padding:9px 16px; border-radius:10px; font-size:14px; text-decoration:none;
                     color:#4b5563; background:#fff; border:1px solid #e5e7eb; }
              .tab.active { background:#2563eb; color:#fff; border-color:#2563eb; font-weight:600; }
              .card { background:#fff; border-radius:16px; padding:26px 26px 22px;
                      box-shadow:0 8px 30px rgba(15,23,42,.06); }
              h1 { font-size:18px; margin:0 0 18px; }
              .flash { margin-bottom:16px; padding:10px 12px; border-radius:10px; font-size:13px;
                       background:#eff6ff; color:#1d4ed8; }
              .status { display:flex; gap:12px; align-items:flex-start; padding:16px;
                        border-radius:12px; border:1px solid #e5e7eb; }
              .status .dot { width:10px; height:10px; border-radius:50%; margin-top:6px; flex:0 0 auto; }
              .status .title { font-weight:600; font-size:15px; margin-bottom:4px; }
              .status .desc { font-size:14px; color:#374151; }
              .status .meta { font-size:12px; color:#6b7280; margin-top:6px; }
              .status.ok { background:#f0fdf4; border-color:#bbf7d0; }
              .status.ok .dot { background:#16a34a; }
              .status.ok .title { color:#15803d; }
              .status.warn { background:#fffbeb; border-color:#fde68a; }
              .status.warn .dot { background:#d97706; }
              .status.warn .title { color:#b45309; }
              .status.bad { background:#fef2f2; border-color:#fecaca; }
              .status.bad .dot { background:#dc2626; }
              .status.bad .title { color:#b91c1c; }
              .actions { margin-top:18px; display:flex; gap:12px; }
              .btn { display:inline-block; padding:10px 20px; border-radius:10px; font-size:14px;
                     font-weight:600; text-decoration:none; background:#2563eb; color:#fff; }
              .btn.ghost { background:#fff; color:#374151; border:1px solid #d1d5db; }
              .hint { margin-top:16px; font-size:12.5px; color:#6b7280; line-height:1.8; }
            </style>
            </head>
            <body>
            <div class="wrap">
              <div class="tabs">
                <a class="tab" href="/uc">个人资料</a>
                <a class="tab active" href="">账号站绑定</a>
              </div>
              <div class="card">
                <h1>账号站绑定</h1>
                %s
                %s
              </div>
            </div>
            </body>
            </html>
            """.formatted(flashHtml, body);
    }

    /* ---------------- 基础设施 ---------------- */

    /**
     * 当前会话用户名；匿名返回 Optional.empty()。
     *
     * <p>注意：插件的 {@code AdditionalWebFilter} 跑在 Halo 安全链之外，
     * {@code ReactiveSecurityContextHolder} 在这里是空的（同一请求里 Halo 自己的 /apis 却能拿到用户）。
     * 因此直接从 WebSession 里读 {@code SPRING_SECURITY_CONTEXT} —— 这也正是 Halo 登录后存放认证对象的位置。</p>
     */
    private Mono<Optional<String>> currentUsername(ServerWebExchange exchange) {
        return exchange.getSession()
            .flatMap(session -> session.getAttribute(SPRING_SECURITY_CONTEXT_ATTR))
            .mapNotNull(attr -> attr instanceof SecurityContext context ? context.getAuthentication() : null)
            .filter(auth -> auth != null
                && auth.isAuthenticated()
                && !(auth instanceof AnonymousAuthenticationToken))
            .map(Authentication::getName)
            .filter(name -> name != null && !name.isBlank())
            .map(Optional::of)
            .onErrorResume(ex -> Mono.empty())
            .defaultIfEmpty(Optional.empty());
    }

    private Mono<OAuthRegisterSettings> settings() {
        return client.fetch(ConfigMap.class, CONFIG_MAP_NAME)
            .map(cm -> {
                String json = cm.getData() == null ? null : cm.getData().get("general");
                if (json == null || json.isBlank()) {
                    return new OAuthRegisterSettings();
                }
                try {
                    return new com.fasterxml.jackson.databind.ObjectMapper()
                        .readValue(json, OAuthRegisterSettings.class);
                } catch (Exception e) {
                    return new OAuthRegisterSettings();
                }
            })
            .defaultIfEmpty(new OAuthRegisterSettings());
    }

    private Mono<Void> json(ServerWebExchange exchange, HttpStatus status, Map<String, Object> body) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().set(HttpHeaders.CACHE_CONTROL, "no-store");
        try {
            byte[] bytes = new com.fasterxml.jackson.databind.ObjectMapper()
                .writeValueAsBytes(body);
            response.getHeaders().setContentLength(bytes.length);
            return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
        } catch (Exception e) {
            return Mono.error(e);
        }
    }

    private Mono<Void> html(ServerWebExchange exchange, String html) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.OK);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().set(HttpHeaders.CACHE_CONTROL, "no-store");
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        response.getHeaders().setContentLength(bytes.length);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }

    /** 302 跳转（GET 场景下用 302 而不是 303，保持与 Halo 自身 /uc 行为一致）。 */
    private Mono<Void> redirect(ServerWebExchange exchange, String location) {
        exchange.getResponse().setStatusCode(HttpStatus.FOUND);
        exchange.getResponse().getHeaders().set(HttpHeaders.LOCATION, location);
        exchange.getResponse().getHeaders().set(HttpHeaders.CONTENT_LENGTH, "0");
        return Mono.empty();
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace("\"", "&quot;");
    }

    @Override
    public int getOrder() {
        // 必须晚于 Spring Security 的会话恢复过滤器（Halo 的 WebFilterChainProxy），
        // 否则 ReactiveSecurityContextHolder 里还没有认证对象，已登录用户会被误判为匿名。
        // 同时要早于业务控制器，保证页面/接口由本插件接管。
        return Ordered.LOWEST_PRECEDENCE - 3000;
    }

    /** base64url 编解码（state 里用）。 */
    static final class Base64Url {
        private Base64Url() {
        }

        static String encode(String value) {
            return java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
        }
    }
}
