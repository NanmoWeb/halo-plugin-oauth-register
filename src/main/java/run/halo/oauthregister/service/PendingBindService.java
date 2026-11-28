package run.halo.oauthregister.service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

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
        pending.put(token, new Pending(haloUsername, Instant.now().plus(TTL)));
        return token;
    }

    /** 取出并作废 token（一次性）。 */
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

    private void cleanup() {
        Instant now = Instant.now();
        pending.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
    }

    private record Pending(String haloUsername, Instant expiresAt) {
    }
}
