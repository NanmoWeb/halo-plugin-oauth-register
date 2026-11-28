package run.halo.oauthregister.service;

import static run.halo.app.extension.index.query.QueryFactory.equal;

import java.time.OffsetDateTime;
import java.util.Comparator;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import run.halo.app.extension.ListOptions;
import org.springframework.data.domain.Sort;
import run.halo.app.extension.Metadata;
import run.halo.app.extension.PageRequestImpl;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.oauthregister.extension.OAuthBinding;
import run.halo.oauthregister.service.OAuthTicketService.AccountIdentity;

/**
 * 维护 Halo 账户与 OAuth（NM Account）账户的对照表。
 *
 * <p>唯一性约束：一个账号站（NM Account）账户只能绑定一个 Halo 账号。
 * 在 OAuth 门禁（回调验证处）即进行校验，已绑定的账号站账户不再颁发票据、
 * 不允许再次注册；写入对照表时也做兜底冲突检测。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OAuthBindingService {


    private final ReactiveExtensionClient client;
    private final UserConnectionService userConnectionService;

    /** 按 Halo 用户名查询绑定记录。 */
    public Mono<OAuthBinding> findByHaloUsername(String haloUsername) {
        if (haloUsername == null || haloUsername.isBlank()) {
            return Mono.empty();
        }
        return client.listBy(
                OAuthBinding.class,
                ListOptions.builder()
                    .fieldQuery(equal("spec.haloUsername", haloUsername))
                    .build(),
                PageRequestImpl.ofSize(1)
            )
            .flatMap(listResult -> listResult.getItems().isEmpty()
                ? Mono.empty()
                : Mono.just(listResult.getItems().getFirst()))
            .switchIfEmpty(Mono.defer(() -> scanAll(binding ->
                haloUsername.equals(binding.getSpec() == null ? null
                    : binding.getSpec().getHaloUsername()))));
    }

    /**
     * 索引查询的兜底：全量遍历后内存过滤。
     *
     * <p>Halo 的 fieldQuery 依赖 Lucene 索引，历史数据被直接写入数据库（或索引损坏/未重建）时
     * 会查不到；对照表规模很小（一个站点几十到几百条），兜底扫描的成本可以忽略。</p>
     */
    private Mono<OAuthBinding> scanAll(java.util.function.Predicate<OAuthBinding> matcher) {
        return client.listAll(OAuthBinding.class, ListOptions.builder().build(), Sort.unsorted())
            .filter(binding -> binding.getSpec() != null && matcher.test(binding))
            .next();
    }

    /** 按账号站（OAuth）用户 ID 查询绑定记录，用于唯一性校验。 */
    public Mono<OAuthBinding> findByOauthUserId(Long oauthUserId) {
        if (oauthUserId == null) {
            return Mono.empty();
        }
        return client.listBy(
                OAuthBinding.class,
                ListOptions.builder()
                    .fieldQuery(equal("spec.oauthUserId", String.valueOf(oauthUserId)))
                    .build(),
                PageRequestImpl.ofSize(1)
            )
            .flatMap(listResult -> listResult.getItems().isEmpty()
                ? Mono.empty()
                : Mono.just(listResult.getItems().getFirst()));
    }

    /**
     * 按账号站（OAuth）用户名查询绑定记录。
     *
     * <p>手动绑定的历史账号通常只知道用户名（拿不到 userinfo 里的数字 ID），
     * 因此唯一性校验需要同时支持按用户名匹配。</p>
     */
    public Mono<OAuthBinding> findByOauthUsername(String oauthUsername) {
        if (oauthUsername == null || oauthUsername.isBlank()) {
            return Mono.empty();
        }
        String target = oauthUsername.trim();
        return client.listBy(
                OAuthBinding.class,
                ListOptions.builder()
                    .fieldQuery(equal("spec.oauthUsername", target))
                    .build(),
                PageRequestImpl.ofSize(1)
            )
            .flatMap(listResult -> listResult.getItems().isEmpty()
                ? Mono.empty()
                : Mono.just(listResult.getItems().getFirst()))
            .switchIfEmpty(Mono.defer(() -> scanAll(binding ->
                target.equals(binding.getSpec().getOauthUsername()))));
    }

    /**
     * 按账号站身份查绑定。
     *
     * <p><b>对照关系以「账号站用户名」为准</b>（用户名才是用户在账号站的登录标识，姓名会重名），
     * 数字 ID 只作历史数据兜底：早期手动绑定没拿到 userinfo 的 ID，只能按用户名建立，
     * 因此先按用户名匹配，未命中再按 ID 兜底。</p>
     */
    public Mono<OAuthBinding> findByIdentity(AccountIdentity identity) {
        if (identity == null) {
            return Mono.empty();
        }
        return findByOauthUsername(identity.username())
            .switchIfEmpty(Mono.defer(() -> findByOauthUserId(identity.userId())));
    }

    /**
     * 手动绑定：把一个已存在的 Halo 账号与账号站账户建立对照（用于门禁上线前的老账号）。
     *
     * <p>约束：同一个账号站账户只能绑定一个 Halo 账号。若该账号站账户已绑定到别的
     * Halo 用户则报错；若该 Halo 用户已有记录则覆盖更新。</p>
     */
    public Mono<OAuthBinding> manualBind(String haloUsername, String oauthUsername,
        String realName) {
        String halo = haloUsername == null ? null : haloUsername.trim();
        String oauth = oauthUsername == null ? null : oauthUsername.trim();
        if (halo == null || halo.isBlank() || oauth == null || oauth.isBlank()) {
            return Mono.error(new IllegalArgumentException("Halo 用户名与账号站用户名都不能为空"));
        }
        return findByOauthUsername(oauth)
            .flatMap(existing -> {
                String otherHalo = existing.getSpec().getHaloUsername();
                if (otherHalo != null && !otherHalo.equals(halo)) {
                    return Mono.<OAuthBinding>error(new IllegalStateException(
                        "账号站账户「" + oauth + "」已绑定 Halo 账号「" + otherHalo
                            + "」，请勿重复绑定"));
                }
                return Mono.just(existing);
            })
            .switchIfEmpty(Mono.defer(() -> findByHaloUsername(halo)))
            .flatMap(existing -> {
                existing.getSpec().setOauthUsername(oauth);
                existing.getSpec().setRealName(realName);
                existing.getSpec().setBoundAt(OffsetDateTime.now());
                return client.update(existing);
            })
            .switchIfEmpty(Mono.defer(() -> {
                OAuthBinding binding = new OAuthBinding();
                binding.setMetadata(new Metadata());
                binding.getMetadata().setName(generateName(halo));
                OAuthBinding.Spec spec = new OAuthBinding.Spec();
                spec.setHaloUsername(halo);
                spec.setOauthUsername(oauth);
                spec.setRealName(realName);
                spec.setBoundAt(OffsetDateTime.now());
                binding.setSpec(spec);
                return client.create(binding);
            }))
            .doOnSuccess(binding -> log.info(
                "已手动绑定: halo={} ↔ oauth={}", halo, oauth));
    }

    /**
     * 「用户中心 → 账号站绑定」：把 OAuth 身份绑定到指定 Halo 账号。
     *
     * <p>双重唯一性：一个 Halo 账号只能绑一个账号站账号；一个账号站账号也只能绑一个 Halo 账号。
     * 任一冲突都返回错误（由调用方转成用户可读提示），不做静默覆盖。</p>
     *
     * @param haloUsername 必须是<b>当前会话</b>的用户名（由服务端从会话取得，不接受前端传值）
     */
    public Mono<OAuthBinding> bind(String haloUsername, AccountIdentity identity) {
        String halo = haloUsername == null ? null : haloUsername.trim();
        if (halo == null || halo.isBlank() || identity == null
            || identity.username() == null || identity.username().isBlank()) {
            return Mono.error(new IllegalArgumentException("绑定信息不完整"));
        }
        return findByHaloUsername(halo)
            .flatMap(existing -> Mono.<OAuthBinding>error(new IllegalStateException(
                "当前博客账号已绑定账号站账号「" + existing.getSpec().getOauthUsername()
                    + "」，如需更换请先联系管理员解除绑定")))
            .switchIfEmpty(Mono.defer(() -> findByOauthUsername(identity.username())
                .flatMap(other -> Mono.<OAuthBinding>error(new IllegalStateException(
                    "账号站账号「" + identity.username() + "」已绑定博客账号「"
                        + other.getSpec().getHaloUsername() + "」，不能重复绑定")))
                .switchIfEmpty(Mono.defer(() -> {
                    OAuthBinding binding = new OAuthBinding();
                    binding.setMetadata(new Metadata());
                    binding.getMetadata().setName(generateName(halo));
                    binding.setSpec(buildSpec(halo, identity));
                    return client.create(binding);
                }))))
            .flatMap(binding -> Mono.defer(() ->
                userConnectionService.upsert(halo, identity.username()).thenReturn(binding)))
            .doOnSuccess(binding -> {
                if (binding != null) {
                    log.info("用户中心绑定成功: halo={} ↔ oauth={}", halo, identity.username());
                }
            });
    }

    /**
     * 解除某个 Halo 账号的绑定（用户中心「解绑」按钮）。
     *
     * @param haloUsername 必须是当前会话用户，由调用方从会话取得
     */
    public Mono<Void> unbind(String haloUsername) {
        if (haloUsername == null || haloUsername.isBlank()) {
            return Mono.error(new IllegalArgumentException("未登录"));
        }
        return findByHaloUsername(haloUsername)
            .flatMap(client::delete)
            .switchIfEmpty(Mono.empty())
            .then(Mono.defer(() -> userConnectionService.remove(haloUsername)))
            .doOnSuccess(ignored -> log.info("已解除账号站绑定: halo={}", haloUsername));
    }

    /** 全部绑定记录，按绑定时间倒序（管理页面使用）。 */
    public Flux<OAuthBinding> listAll() {
        Comparator<OAuthBinding> byBoundAtDesc = Comparator.comparing(
            (OAuthBinding binding) -> {
                OffsetDateTime boundAt = binding.getSpec() == null
                    ? null : binding.getSpec().getBoundAt();
                return boundAt == null ? OffsetDateTime.MIN : boundAt;
            }).reversed();
        // 注意：client.list(clazz, predicate, comparator) 的 predicate 传 null 时 Halo 会返回空流，
        // 这里用 listAll + 内存排序，避免「控制台看不到任何对照记录」。
        return client.listAll(OAuthBinding.class, ListOptions.builder().build(), Sort.unsorted())
            .sort(byBoundAtDesc);
    }

    /** 按 metadata.name 删除绑定记录（管理页解绑）。 */
    public Mono<Void> delete(String metadataName) {
        return client.fetch(OAuthBinding.class, metadataName)
            .flatMap(client::delete)
            .then()
            .doOnSuccess(ignored ->
                log.info("已删除 OAuth 对照记录: {}", metadataName));
    }

    /**
     * 记录绑定。写入前做唯一性兜底检测：
     * 同一账号站用户名已绑定到其它 Halo 账号时报错，拒绝写入。
     */
    public Mono<Void> record(String haloUsername, AccountIdentity identity) {
        if (haloUsername == null || haloUsername.isBlank()) {
            return Mono.empty();
        }
        return findByOauthUsername(identity.username())
            .flatMap(existing -> {
                String existingHalo = existing.getSpec().getHaloUsername();
                if (existingHalo != null && existingHalo.equals(haloUsername)) {
                    // 同一 Halo 用户重复提交注册，仅刷新信息
                    return update(existing, haloUsername, identity);
                }
                return Mono.<OAuthBinding>error(new IllegalStateException(
                    "账号站账户 " + identity.username() + " 已绑定 Halo 账号 "
                        + existingHalo + "，一个账户只能注册一个博客账号"));
            })
            .switchIfEmpty(Mono.defer(() -> create(haloUsername, identity)))
            .flatMap(binding -> Mono.defer(() ->
                userConnectionService.upsert(haloUsername, identity.username()).thenReturn(binding)))
            .then()
            .doOnSuccess(ignored -> log.info(
                "已记录 OAuth 注册对照表: halo={} ↔ oauth={}({})", haloUsername,
                identity.username(), identity.userId()))
            .onErrorResume(ex -> {
                log.error("记录 OAuth 对照表失败: halo={}", haloUsername, ex);
                return Mono.empty();
            });
    }

    private Mono<OAuthBinding> create(String haloUsername, AccountIdentity identity) {
        OAuthBinding binding = new OAuthBinding();
        binding.setMetadata(new Metadata());
        binding.getMetadata().setName(generateName(haloUsername));
        binding.setSpec(buildSpec(haloUsername, identity));
        return client.create(binding);
    }

    private Mono<OAuthBinding> update(OAuthBinding existing, String haloUsername,
        AccountIdentity identity) {
        // 已绑定为同一 Halo 用户（重复注册提交）时仅刷新信息，其余字段保持不变
        existing.setSpec(buildSpec(existing.getSpec().getHaloUsername(), identity));
        return client.update(existing);
    }

    private OAuthBinding.Spec buildSpec(String haloUsername, AccountIdentity identity) {
        OAuthBinding.Spec spec = new OAuthBinding.Spec();
        spec.setHaloUsername(haloUsername);
        spec.setOauthUserId(identity.userId());
        spec.setOauthUsername(identity.username());
        spec.setRealName(identity.realName());
        spec.setBoundAt(OffsetDateTime.now());
        return spec;
    }

    private String generateName(String haloUsername) {
        String slug = haloUsername.toLowerCase().replaceAll("[^a-z0-9-]", "-");
        return "binding-" + slug + "-" + Long.toHexString(System.currentTimeMillis());
    }
}
