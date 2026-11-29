package run.halo.oauthregister.service;

import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.AuthProvider;
import run.halo.app.extension.Metadata;
import run.halo.app.extension.ReactiveExtensionClient;

/**
 * 向 Halo 注册「NM Account」这个身份提供方。
 *
 * <p>Halo 2.2x 的用户中心「身份认证」区、登录页的「其他登录方式」都读
 * {@code auth.halo.run/v1alpha1/AuthProvider} 这份登记表：带
 * {@code auth.halo.run/auth-binding=true} 标签的提供方会出现在用户中心的账号绑定列表里，
 * 绑定/解绑按钮分别指向 {@code spec.bindingUrl} / {@code spec.unbindUrl}。
 * 这样不需要往 UC SPA 里注入页签，UI 由 Halo 自己渲染。</p>
 */
@Slf4j
@Service
public class AuthProviderRegistrar {

    /** 提供方 ID，同时用作 UserConnection 的 registrationId。 */
    public static final String PROVIDER_NAME = "nm-account";
    static final String AUTH_PROVIDER_GROUP = "auth.halo.run";

    /** 绑定入口（本插件处理）。 */
    public static final String BINDING_URL = "/oauth-bind";
    /** 解绑入口（本插件处理）。 */
    public static final String UNBIND_URL = "/oauth-unbind";
    /** 登录入口（本插件处理）。 */
    public static final String AUTHENTICATION_URL = "/oauth-login";

    private final ReactiveExtensionClient client;

    public AuthProviderRegistrar(ReactiveExtensionClient client) {
        this.client = client;
    }

    /** 注册（幂等）：已存在则更新描述与入口地址，避免插件升级后仍指向旧地址。 */
    public Mono<AuthProvider> register() {
        return client.fetch(AuthProvider.class, PROVIDER_NAME)
            .flatMap(existing -> {
                existing.setSpec(buildSpec());
                return client.update(existing);
            })
            .switchIfEmpty(Mono.defer(() -> client.create(newProvider())))
            .doOnSuccess(p -> log.info("[oauth-register] 已登记身份提供方 {}（绑定/解绑/登录入口就绪）",
                PROVIDER_NAME))
            .doOnError(e -> log.warn("[oauth-register] 登记身份提供方失败: {}", e.getMessage()));
    }

    /**
     * 插件停用/卸载时清理登记，避免用户中心里残留一个点了没反应的提供方。
     *
     * <p>注意：停插件时 AuthProvider 的 Scheme 可能已经被回收，直接调用会同步抛
     * {@code SchemeNotFoundException} 并让 pf4j 报 "Cannot stop plugin"；
     * 因此这里既 catch 同步异常，也把 fetch 挪到 defer 里（订阅时才执行）。</p>
     */
    public Mono<Void> unregister() {
        return Mono.defer(() -> {
                try {
                    return client.fetch(AuthProvider.class, PROVIDER_NAME)
                        .flatMap(client::delete)
                        .then();
                } catch (Exception e) {
                    log.debug("[oauth-register] 跳过身份提供方清理: {}", e.getMessage());
                    return Mono.empty();
                }
            })
            .onErrorResume(e -> {
                log.debug("[oauth-register] 清理身份提供方失败（可忽略）: {}", e.getMessage());
                return Mono.empty();
            });
    }

    private AuthProvider newProvider() {
        AuthProvider provider = new AuthProvider();
        Metadata metadata = new Metadata();
        metadata.setName(PROVIDER_NAME);
        // 这个标签决定它是否出现在「账号绑定」列表里
        metadata.setLabels(Map.of("auth.halo.run/auth-binding", "true"));
        provider.setMetadata(metadata);
        provider.setSpec(buildSpec());
        return provider;
    }

    private AuthProvider.AuthProviderSpec buildSpec() {
        AuthProvider.AuthProviderSpec spec = new AuthProvider.AuthProviderSpec();
        spec.setDisplayName("NM Account");
        spec.setDescription("使用 NM Account（账号站）登录或绑定本账号");
        spec.setAuthType(AuthProvider.AuthType.OAUTH2);
        spec.setAuthenticationUrl(AUTHENTICATION_URL);
        spec.setBindingUrl(BINDING_URL);
        spec.setUnbindUrl(UNBIND_URL);
        spec.setRememberMeSupport(false);
        return spec;
    }
}
