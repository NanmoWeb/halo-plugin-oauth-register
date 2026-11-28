package run.halo.oauthregister.service;

import java.time.Instant;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.UserConnection;
import run.halo.app.extension.ListOptions;
import run.halo.app.extension.Metadata;
import run.halo.app.extension.ReactiveExtensionClient;

/**
 * 维护 Halo 原生的 {@code UserConnection}（用户 ↔ 身份提供方 的绑定记录）。
 *
 * <p>用户中心的「身份认证」区就是按 {@code registrationId + spec.username} 判断
 * 「该用户是否已绑定该提供方」的：有记录 → 显示已绑定 + 解绑按钮；没有 → 显示绑定按钮。
 * 所以插件的自有对照表（{@code OAuthBinding}）负责业务规则，这一份只是给 Halo UI 看的镜像。</p>
 */
@Slf4j
@Service
public class UserConnectionService {

    private final ReactiveExtensionClient client;

    public UserConnectionService(ReactiveExtensionClient client) {
        this.client = client;
    }

    /** 写入/刷新绑定记录（同一 provider 同一用户只保留一条）。 */
    public Mono<Void> upsert(String haloUsername, String providerUserId) {
        return find(haloUsername)
            .flatMap(existing -> {
                existing.getSpec().setProviderUserId(providerUserId);
                existing.getSpec().setUpdatedAt(Instant.now());
                return client.update(existing);
            })
            .switchIfEmpty(Mono.defer(() -> client.create(build(haloUsername, providerUserId))))
            .doOnNext(c -> log.info("[oauth-register] 已写入 UserConnection: {} -> {}",
                haloUsername, providerUserId))
            .then();
    }

    /** 解除绑定记录（不存在时静默）。 */
    public Mono<Void> remove(String haloUsername) {
        return find(haloUsername).flatMap(client::delete).then();
    }

    private Mono<UserConnection> find(String haloUsername) {
        return client.listAll(UserConnection.class, ListOptions.builder().build(), Sort.unsorted())
            .filter(connection -> connection.getSpec() != null
                && AuthProviderRegistrar.PROVIDER_NAME.equals(connection.getSpec().getRegistrationId())
                && haloUsername.equals(connection.getSpec().getUsername()))
            .next();
    }

    private UserConnection build(String haloUsername, String providerUserId) {
        UserConnection connection = new UserConnection();
        Metadata metadata = new Metadata();
        metadata.setName("nm-account-" + UUID.randomUUID().toString().replace("-", ""));
        connection.setMetadata(metadata);
        UserConnection.UserConnectionSpec spec = new UserConnection.UserConnectionSpec();
        spec.setRegistrationId(AuthProviderRegistrar.PROVIDER_NAME);
        spec.setUsername(haloUsername);
        spec.setProviderUserId(providerUserId);
        spec.setUpdatedAt(Instant.now());
        connection.setSpec(spec);
        return connection;
    }
}
