package run.halo.oauthregister;

import static run.halo.app.extension.index.IndexAttributeFactory.simpleAttribute;

import org.springframework.stereotype.Component;
import run.halo.app.extension.Scheme;
import run.halo.app.extension.SchemeManager;
import run.halo.app.extension.index.IndexSpec;
import run.halo.app.plugin.BasePlugin;
import run.halo.app.plugin.PluginContext;
import run.halo.oauthregister.extension.OAuthBinding;
import run.halo.oauthregister.service.AuthProviderRegistrar;

@Component
public class OAuthRegisterPlugin extends BasePlugin {

    private final SchemeManager schemeManager;
    private final AuthProviderRegistrar authProviderRegistrar;

    public OAuthRegisterPlugin(PluginContext context, SchemeManager schemeManager,
        AuthProviderRegistrar authProviderRegistrar) {
        super(context);
        this.schemeManager = schemeManager;
        this.authProviderRegistrar = authProviderRegistrar;
    }

    @Override
    public void start() {
        schemeManager.register(OAuthBinding.class, indexSpecs -> {
            indexSpecs.add(new IndexSpec()
                .setName("spec.haloUsername")
                .setUnique(false)
                .setIndexFunc(simpleAttribute(
                    OAuthBinding.class,
                    binding -> binding.getSpec() == null ? null
                        : binding.getSpec().getHaloUsername()
                )));
            indexSpecs.add(new IndexSpec()
                .setName("spec.oauthUserId")
                .setUnique(false)
                .setIndexFunc(simpleAttribute(
                    OAuthBinding.class,
                    binding -> binding.getSpec() == null
                        || binding.getSpec().getOauthUserId() == null ? null
                        : String.valueOf(binding.getSpec().getOauthUserId())
                )));
            indexSpecs.add(new IndexSpec()
                .setName("spec.oauthUsername")
                .setUnique(false)
                .setIndexFunc(simpleAttribute(
                    OAuthBinding.class,
                    binding -> binding.getSpec() == null ? null
                        : binding.getSpec().getOauthUsername()
                )));
        });
        // 把「NM Account」登记成 Halo 的身份提供方：用户中心「身份认证」区会自动出现绑定入口
        authProviderRegistrar.register().subscribe();
    }

    @Override
    public void stop() {
        try {
            Scheme scheme = schemeManager.get(OAuthBinding.class);
            if (scheme != null) {
                schemeManager.unregister(scheme);
            }
        } catch (Exception ignored) {
        }
        authProviderRegistrar.unregister().subscribe();
    }
}
