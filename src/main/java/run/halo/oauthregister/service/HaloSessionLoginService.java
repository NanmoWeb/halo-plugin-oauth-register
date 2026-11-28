package run.halo.oauthregister.service;

import java.util.ArrayList;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.server.context.ServerSecurityContextRepository;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.User;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.app.security.LoginHandlerEnhancer;

/**
 * 由插件自行完成「账号站 OAuth 登录」的会话建立。
 *
 * <p>Halo 的登录本来就是 Spring Security 的会话态：把认证对象写进
 * {@link ServerSecurityContextRepository}（Halo 容器里的 Bean）即可让后续请求带上登录身份；
 * 这与官方 OAuth2 登录插件 {@code HaloOAuth2AuthenticationWebFilter} 的做法一致。
 * 登录成功后再调用 {@link LoginHandlerEnhancer}，让 Halo 的「设备管理 / 记住我」等
 * 增强逻辑照常生效——这是 Halo 为自定义登录方式预留的扩展点。</p>
 */
@Slf4j
@Service
public class HaloSessionLoginService {

    /** Halo 把用户的角色名放在这个注解里，逗号分隔。 */
    private static final String ROLE_NAMES_ANNO = "rbac.authorization.halo.run/role-names";

    private final ReactiveExtensionClient client;
    private final ServerSecurityContextRepository securityContextRepository;
    private final ObjectProvider<LoginHandlerEnhancer> loginHandlerEnhancer;

    public HaloSessionLoginService(ReactiveExtensionClient client,
        ServerSecurityContextRepository securityContextRepository,
        ObjectProvider<LoginHandlerEnhancer> loginHandlerEnhancer) {
        this.client = client;
        this.securityContextRepository = securityContextRepository;
        this.loginHandlerEnhancer = loginHandlerEnhancer;
    }

    /**
     * 以指定 Halo 用户名建立会话。
     *
     * @return true = 登录成功；false = 用户不存在或已禁用
     */
    public Mono<Boolean> login(ServerWebExchange exchange, String haloUsername) {
        if (!StringUtils.hasText(haloUsername)) {
            return Mono.just(false);
        }
        return client.fetch(User.class, haloUsername)
            .filter(user -> user.getSpec() == null || !Boolean.TRUE.equals(user.getSpec().getDisabled()))
            .flatMap(user -> {
                Authentication authentication = buildAuthentication(user);
                SecurityContextImpl context = new SecurityContextImpl(authentication);
                return securityContextRepository.save(exchange, context)
                    .then(enhance(exchange, authentication))
                    .thenReturn(true);
            })
            .defaultIfEmpty(false);
    }

    /** Halo 的登录增强（设备管理、记住我等）；没有实现时跳过。 */
    private Mono<Void> enhance(ServerWebExchange exchange, Authentication authentication) {
        LoginHandlerEnhancer enhancer = loginHandlerEnhancer.getIfAvailable();
        if (enhancer == null) {
            return Mono.empty();
        }
        return enhancer.onLoginSuccess(exchange, authentication)
            .onErrorResume(ex -> {
                log.warn("[oauth-register] 登录增强处理失败（不影响登录）: {}", ex.getMessage());
                return Mono.<Void>empty();
            });
    }

    private Authentication buildAuthentication(User user) {
        UserDetails userDetails = org.springframework.security.core.userdetails.User
            .withUsername(user.getMetadata().getName())
            .password("!oauth-login-no-password!")
            .authorities(authoritiesOf(user))
            .build();
        // 这里用用户名/密码令牌承载「已认证」状态：Halo 的鉴权基于角色名（authorities），
        // 与 Halo 自身 UserDetailsService 的计算口径一致。
        return UsernamePasswordAuthenticationToken.authenticated(
            userDetails, null, userDetails.getAuthorities());
    }

    /**
     * 从 User 扩展上的角色注解还原权限列表。
     *
     * <p>Halo 的 {@code rbac.authorization.halo.run/role-names} 存的是逗号分隔的角色名，
     * 鉴权时直接比对角色名，因此这里按原名下发，不做 {@code ROLE_} 前缀改写。</p>
     */
    private List<GrantedAuthority> authoritiesOf(User user) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        var metadata = user.getMetadata();
        var annotations = metadata == null ? null : metadata.getAnnotations();
        String names = annotations == null ? null : annotations.get(ROLE_NAMES_ANNO);
        if (!StringUtils.hasText(names)) {
            return authorities;
        }
        for (String name : names.split(",")) {
            String trimmed = name.trim();
            if (!trimmed.isEmpty()) {
                authorities.add(new SimpleGrantedAuthority(trimmed));
            }
        }
        return authorities;
    }
}
