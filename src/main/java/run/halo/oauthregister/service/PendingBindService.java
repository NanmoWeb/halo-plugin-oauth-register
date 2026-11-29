package run.halo.oauthregister.service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;
import run.halo.oauthregister.service.OAuthTicketService.AccountIdentity;

/**
 * 「绑定账号站」流程的一次性令牌。
 *
 * <p>安全问题：OAuth 回调时浏览器会带回 state，而 state 是客户端可控的。
 * 如果把「要绑定到哪个 Halo 用户」放进 state，攻击者就能构造 state 把自己的账号站账号
 * 绑到别人的博客账号上。因此这里把用户身份留在服务端：发起绑定时生成随机 token →
 * 记住 token 对应的 Halo 用户名；回调时用 token 反查，再与当前会话用户比对。</p>
 */
@Service
public class PendingBindService {

    private static final Duration TTL = Duration.ofMinutes(10);

    private final Map<String, Pending> pending = new ConcurrentHashMap<>();

    /** 为某个 Halo 用户发起一次绑定流程，返回随机 token。 */
    public String create(String haloUsername) {
        cleanup();
        String token = UUID.randomUUID().toString().replace("-", "");
        pending.put(token, new Pending(haloUsername, Instant.now().plus(TTL), null));
        return token;
    }

    /** 取出并作废 token（一次性），返回发起绑定的 Halo 用户名。 */
    public String consume(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        Pending value = pending.remove(token);
        if (value == null || value.expiresAt().isBefore(Instant.now())) {
            return null;
        }
        return value.haloUsername();
    }

    /**
     * OAuth 回调拿到身份后，把身份暂存到同一个 token 上（token 由服务端签发，客户端改不了目标用户）。
     */
    public boolean attachIdentity(String token, AccountIdentity identity) {
        if (token == null || token.isBlank() || identity == null) {
            return false;
        }
        Pending updated = pending.computeIfPresent(token, (key, value) ->
            value.expiresAt().isBefore(Instant.now())
                ? null
                : new Pending(value.haloUsername(), value.expiresAt(), identity));
        return updated != null;
    }

    /**
     * 领取一次「已验证身份」的绑定请求（一次性）。
     *
     * @return 记录，包含<b>服务端记录的</b> Halo 用户名与账号站身份
     */
    public Pending claim(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        Pending value = pending.remove(token);
        if (value == null || value.expiresAt().isBefore(Instant.now()) || value.identity() == null) {
            return null;
        }
        return value;
    }

    private void cleanup() {
        Instant now = Instant.now();
        pending.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
    }

    /** 一次绑定请求的上下文。 */
    public record Pending(String haloUsername, Instant expiresAt, AccountIdentity identity) {
    }
}
