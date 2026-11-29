package run.halo.oauthregister.endpoint;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;
import run.halo.app.extension.ConfigMap;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.oauthregister.config.OAuthRegisterSettings;
import run.halo.oauthregister.service.OAuthBindingService;
import run.halo.oauthregister.service.OAuthClientService;
import run.halo.oauthregister.service.PendingBindService;

/**
 * 「账号站绑定」的用户侧接口。
 *
 * <p>用户中心的「账号站绑定」页签（前端扩展点 {@code uc:user:profile:tabs:create}）调用这里。</p>
 *
 * <p><b>为什么用 RouterFunction 而不是 WebFilter：</b>插件的 {@code AdditionalWebFilter}
 * 跑在 Halo 安全链之外，{@code ReactiveSecurityContextHolder} 是空的；而 RouterFunction 端点
 * 处于安全链内部（官方 auth-passkey 插件同样如此取当前用户），既拿得到认证态，
 * 又天然由 Halo 拦截未登录请求。</p>
 *
 * <p><b>鉴权口径：</b>当前用户一律来自服务端安全上下文，接口不接受任何 userId/username 参数。</p>
 */
@Slf4j
@Configuration
public class BindingEndpoint {

    private static final String BASE = "/apis/oauth-register.api.halo.run/v1alpha1/binding";
    /** 跳回用户中心时要落在「账号站绑定」页签上（Halo UC 用 ?tab=<插件id> 切页签）。 */
    private static final String TAB_BINDINGS = "/uc/profile?tab=oauth-register%3Abinding";
    private static final ObjectMapper MAPPER = new ObjectMapper()
        .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final OAuthBindingService bindingService;
    private final PendingBindService pendingBindService;
    private final OAuthClientService oauthClient;
    private final ReactiveExtensionClient client;

    public BindingEndpoint(OAuthBindingService bindingService,
        PendingBindService pendingBindService, OAuthClientService oauthClient,
        ReactiveExtensionClient client) {
        this.bindingService = bindingService;
        this.pendingBindService = pendingBindService;
        this.oauthClient = oauthClient;
        this.client = client;
    }

    @Bean
    public RouterFunction<ServerResponse> oauthBindingRoutes() {
        return RouterFunctions.route()
            // 当前用户绑定状态
            .GET(BASE + "/me", this::status)
            // 发起绑定（浏览器跳转）
            .GET("/oauth-bind", this::startBind)
            // OAuth 回调后的落库（必须由端点完成：这里才拿得到会话用户）
            .GET("/oauth-bind/complete", this::completeBind)
            // 解绑（浏览器跳转）
            .GET("/oauth-unbind", this::unbind)
            .build();
    }

    /* ---------------- 状态 ---------------- */

    private Mono<ServerResponse> status(ServerRequest request) {
        return currentUsername().flatMap(user -> bindingService.findByHaloUsername(user)
            .map(binding -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("bound", true);
                body.put("haloUsername", user);
                body.put("oauthUsername", binding.getSpec().getOauthUsername());
                body.put("realName", binding.getSpec().getRealName());
                body.put("boundAt", binding.getSpec().getBoundAt() == null ? null
                    : binding.getSpec().getBoundAt().toString());
                return body;
            })
            .defaultIfEmpty(new LinkedHashMap<>(Map.of("bound", false, "haloUsername", user)))
            .flatMap(body -> ServerResponse.ok().bodyValue(body))
            .onErrorResume(ex -> {
                log.warn("[oauth-register] 查询绑定状态失败: {}", ex.getMessage());
                return ServerResponse.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .bodyValue(Map.of("bound", false, "error", "查询失败，请稍后重试"));
            }))
            .switchIfEmpty(ServerResponse.status(HttpStatus.UNAUTHORIZED)
                .bodyValue(Map.of("bound", false, "error", "未登录")));
    }

    /* ---------------- 绑定 ---------------- */

    private Mono<ServerResponse> startBind(ServerRequest request) {
        return currentUsername().flatMap(user -> bindingService.findByHaloUsername(user)
            .flatMap(bound -> redirect(TAB_BINDINGS + "&bind=bound&oauth="
                + encode(bound.getSpec().getOauthUsername())))
            .switchIfEmpty(Mono.defer(() -> {
                String token = pendingBindService.create(user);
                String state = java.util.Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(("bind|" + token).getBytes(StandardCharsets.UTF_8))
                    + "." + Long.toHexString(System.currentTimeMillis());
                return loadSettings().flatMap(settings -> {
                    if (!settings.isConfigured()) {
                        return redirect(TAB_BINDINGS + "&bind=error&msg="
                            + encode("插件尚未配置账号站 OAuth 参数"));
                    }
                    String redirectUri = oauthClient.resolveSiteRoot(request.exchange())
                        + OAuthRegisterSettings.CALLBACK_PATH;
                    String url = oauthClient.buildAuthorizeUrl(settings, state, redirectUri);
                    log.info("[oauth-register] 用户 {} 发起账号站绑定", user);
                    return redirect(url);
                });
            })))
            .switchIfEmpty(redirect("/login?authentication_required"));
    }

    /* ---------------- 回调落库 ---------------- */

    /**
     * 完成绑定：token 由服务端签发（发起绑定时记录目标用户），回调里只往上挂「账号站身份」。
     * 这里再用当前会话用户与 token 里的目标用户比对，不一致即拒绝，避免把绑定写到别人账号上。
     */
    private Mono<ServerResponse> completeBind(ServerRequest request) {
        String token = request.queryParam("token").orElse(null);
        PendingBindService.Pending pending = pendingBindService.claim(token);
        if (pending == null) {
            return redirect(TAB_BINDINGS + "&bind=error&msg="
                + encode("绑定请求已过期，请重新发起绑定"));
        }
        return currentUsername()
            .flatMap(user -> {
                if (!pending.haloUsername().equals(user)) {
                    log.warn("[oauth-register] 绑定越权拦截：会话用户 {}，绑定目标 {}", user,
                        pending.haloUsername());
                    return redirect(TAB_BINDINGS + "&bind=error&msg="
                        + encode("登录状态已变化，请重新发起绑定"));
                }
                return bindingService.bind(user, pending.identity())
                    .flatMap(binding -> redirect(TAB_BINDINGS + "&bind=success"))
                    .onErrorResume(ex -> redirect(TAB_BINDINGS + "&bind=error&msg="
                        + encode(ex.getMessage() == null ? "绑定失败，请稍后重试" : ex.getMessage())));
            })
            .switchIfEmpty(redirect("/login?authentication_required"));
    }

    /* ---------------- 解绑 ---------------- */

    private Mono<ServerResponse> unbind(ServerRequest request) {
        return currentUsername()
            .flatMap(user -> bindingService.unbind(user)
                .then(redirect(TAB_BINDINGS + "&bind=unbound"))
                .onErrorResume(ex -> {
                    log.warn("[oauth-register] 解绑失败: {}", ex.getMessage());
                    return redirect(TAB_BINDINGS + "&bind=error&msg=" + encode("解绑失败，请稍后重试"));
                }))
            .switchIfEmpty(redirect("/login?authentication_required"));
    }

    /* ---------------- 基础设施 ---------------- */

    /**
     * 当前登录用户名；未登录返回空。
     *
     * <p>注意：Spring Security 的匿名认证 {@code isAuthenticated()} 也是 true，
     * 必须显式排除 {@link AnonymousAuthenticationToken}，否则匿名请求会被当成 "anonymousUser"。</p>
     */
    private Mono<String> currentUsername() {
        return ReactiveSecurityContextHolder.getContext()
            .map(ctx -> ctx.getAuthentication())
            .filter(auth -> auth != null
                && auth.isAuthenticated()
                && !(auth instanceof AnonymousAuthenticationToken))
            .map(Authentication::getName)
            .filter(name -> name != null && !name.isBlank());
    }

    private Mono<OAuthRegisterSettings> loadSettings() {
        return client.fetch(ConfigMap.class, "oauth-register-config")
            .map(cm -> {
                String json = cm.getData() == null ? null : cm.getData().get("general");
                if (json == null || json.isBlank()) {
                    return new OAuthRegisterSettings();
                }
                try {
                    return MAPPER.readValue(json, OAuthRegisterSettings.class);
                } catch (Exception e) {
                    return new OAuthRegisterSettings();
                }
            })
            .defaultIfEmpty(new OAuthRegisterSettings());
    }

    private Mono<ServerResponse> redirect(String location) {
        return ServerResponse.status(HttpStatus.FOUND)
            .location(URI.create(location))
            .build();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
