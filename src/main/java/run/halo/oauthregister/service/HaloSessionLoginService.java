package run.halo.oauthregister.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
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
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final ReactiveExtensionClient client;
    private final ServerSecurityContextRepository securityContextRepository;
    private final ObjectProvider<LoginHandlerEnhancer> loginHandlerEnhancer;
    private final ObjectProvider<ReactiveUserDetailsService> userDetailsServices;

    public HaloSessionLoginService(ReactiveExtensionClient client,
        ServerSecurityContextRepository securityContextRepository,
        ObjectProvider<LoginHandlerEnhancer> loginHandlerEnhancer,
        ObjectProvider<ReactiveUserDetailsService> userDetailsServices) {
        this.client = client;
        this.securityContextRepository = securityContextRepository;
        this.loginHandlerEnhancer = loginHandlerEnhancer;
        this.userDetailsServices = userDetailsServices;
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
            .flatMap(user -> buildAuthentication(user)
                .flatMap(authentication -> {
                    SecurityContextImpl context = new SecurityContextImpl(authentication);
                    return securityContextRepository.save(exchange, context)
                        .then(enhance(exchange, authentication))
                        .thenReturn(true);
                }))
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

    /**
     * 构造认证对象。
     *
     * <p>优先用 Halo 自己的 {@link ReactiveUserDetailsService}：它给出的 authorities 与
     * 密码登录完全一致（角色名 + RBAC 规则）。<b>不要自己拼</b>——用户上的
     * {@code rbac.authorization.halo.run/role-names} 是 JSON 数组字符串（形如 ["super-role"]），
     * 直接按逗号切成权限名会得到非法值，导致登录后所有需要权限的接口 403
     * （表现为：登录成功但用户中心整体加载失败、页签消失）。</p>
     */
    private Mono<Authentication> buildAuthentication(User user) {
        ReactiveUserDetailsService service = userDetailsServices.getIfAvailable();
        if (service == null) {
            log.warn("[oauth-register] 未找到 ReactiveUserDetailsService，回退到手工构造权限（可能缺少角色）");
            return Mono.just(buildAuthenticationManually(user));
        }
        return service.findByUsername(user.getMetadata().getName())
            .map(userDetails -> (Authentication) UsernamePasswordAuthenticationToken
                .authenticated(userDetails, null, userDetails.getAuthorities()))
            .switchIfEmpty(Mono.fromSupplier(() -> buildAuthenticationManually(user)));
    }

    private Authentication buildAuthenticationManually(User user) {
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
        var annotations = user.getMetadata() == null ? null : user.getMetadata().getAnnotations();
        String names = annotations == null ? null : annotations.get(ROLE_NAMES_ANNO);
        if (!StringUtils.hasText(names)) {
            return authorities;
        }
        // 注解值是 JSON 数组字符串：["super-role","role-xxx"]，也兼容早期的逗号分隔写法
        String value = names.trim();
        if (value.startsWith("[")) {
            try {
                for (String name : MAPPER.readValue(value, String[].class)) {
                    if (StringUtils.hasText(name)) {
                        authorities.add(new SimpleGrantedAuthority(name.trim()));
                    }
                }
                return authorities;
            } catch (Exception e) {
                log.warn("[oauth-register] 解析角色注解失败，回退按逗号切分: {}", e.getMessage());
                value = value.substring(1, Math.max(1, value.length() - 1));
            }
        }
        for (String name : value.split(",")) {
            String trimmed = name.replace("\"", "").replace("[", "").replace("]", "").trim();
            if (!trimmed.isEmpty()) {
                authorities.add(new SimpleGrantedAuthority(trimmed));
            }
        }
        return authorities;
    }
}
