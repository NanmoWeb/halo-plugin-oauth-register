package run.halo.oauthregister.config;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import lombok.Data;

@Data
public class OAuthRegisterSettings {

    private static final List<String> DEFAULT_REGISTRATION_PAGE_PATTERNS = List.of(
        "/signup", "/register", "/uc/register"
    );

    private static final List<String> DEFAULT_REGISTRATION_API_PATTERNS = List.of(
        "/signup",
        "/apis/uc.api.registration.halo.run/v1alpha1/register",
        "/apis/uc.api.halo.run/v1alpha1/register",
        "/apis/api.uc.halo.run/v1alpha1/register"
    );

    /** OAuth 回调路径，由插件自行处理（对应账号站 oauth_client 的 redirect_uri）。 */
    public static final String CALLBACK_PATH =
        "/apis/oauth-register.api.halo.run/v1alpha1/callback";

    /** 「账号站登录」入口默认路径；登录模式与注册门禁共用同一个回调。 */
    public static final String DEFAULT_LOGIN_PATH = "/oauth-login";

    /** 登录失败/未注册提示页（独立渲染，不属 /apis）。 */
    public static final String LOGIN_RESULT_PATH = "/oauth-login-result";

    private Boolean enabled = true;

    private String authServerUrl = "https://user.nmkangaroo.top";

    private String clientId = "halo";

    private String clientSecret = "";

    private String redirectUri =
        "https://nmkangaroo.top/apis/oauth-register.api.halo.run/v1alpha1/callback";

    /** true（默认）= 回调地址跟随访问域名；false = 固定用上面的 redirectUri。 */
    private Boolean dynamicRedirect = true;

    private String registrationPagePatterns = "/signup\n/register\n/uc/register";

    private String registrationApiPatterns =
        "/signup\n"
            + "/apis/uc.api.registration.halo.run/v1alpha1/register\n"
            + "/apis/uc.api.halo.run/v1alpha1/register\n"
            + "/apis/api.uc.halo.run/v1alpha1/register";

    private String gateMessage = "已通过 OAuth 身份验证，请完成注册";

    /** 是否开放「账号站登录」入口（按对照表匹配已有博客账号）。 */
    private Boolean enableLogin = true;

    /** 登录入口路径，默认 /oauth-login。 */
    private String loginPath = DEFAULT_LOGIN_PATH;

    /** 登录成功后的落地路径，默认 /uc（有用户中心则进个人中心，否则回首页）。 */
    private String loginSuccessPath = "/uc";

    public boolean isEnabledSafely() {
        return Boolean.TRUE.equals(enabled);
    }

    public boolean isLoginEnabledSafely() {
        return Boolean.TRUE.equals(enableLogin);
    }

    /** 登录入口路径，保证以 / 开头。 */
    public String getLoginPathSafely() {
        String path = trimToNull(loginPath);
        if (path == null) {
            return DEFAULT_LOGIN_PATH;
        }
        return path.startsWith("/") ? path : "/" + path;
    }

    /** 登录后落地路径，只允许站内相对路径，防开放重定向。 */
    public String getLoginSuccessPathSafely() {
        String path = trimToNull(loginSuccessPath);
        if (path == null || !path.startsWith("/") || path.startsWith("//")) {
            return "/";
        }
        return path;
    }

    public List<String> getRegistrationPagePatternList() {
        return mergeWithDefaults(registrationPagePatterns, DEFAULT_REGISTRATION_PAGE_PATTERNS);
    }

    public List<String> getRegistrationApiPatternList() {
        return mergeWithDefaults(registrationApiPatterns, DEFAULT_REGISTRATION_API_PATTERNS);
    }

    /** 形如 https://user.nmkangaroo.top，去掉末尾斜杠。 */
    public String getAuthServerUrlSafely() {
        String url = trimToNull(authServerUrl);
        if (url == null) {
            return null;
        }
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    public String getClientIdSafely() {
        return trimToNull(clientId);
    }

    public String getClientSecretSafely() {
        return trimToNull(clientSecret);
    }

    public String getRedirectUriSafely() {
        return trimToNull(redirectUri);
    }

    public boolean isDynamicRedirectSafely() {
        return Boolean.TRUE.equals(dynamicRedirect);
    }

    public String getGateMessageSafely() {
        return trimToNull(gateMessage);
    }

    /** OAuth 配置是否完整（完整才启用门禁，避免误伤注册）。 */
    public boolean isConfigured() {
        return isEnabledSafely()
            && getAuthServerUrlSafely() != null
            && getClientIdSafely() != null
            && getClientSecretSafely() != null
            && (isDynamicRedirectSafely() || getRedirectUriSafely() != null);
    }

    private List<String> splitLines(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        return Arrays.stream(value.split("\\r?\\n"))
            .map(String::trim)
            .filter(s -> !s.isBlank())
            .filter(Objects::nonNull)
            .distinct()
            .collect(Collectors.toList());
    }

    private List<String> mergeWithDefaults(String value, List<String> defaults) {
        LinkedHashSet<String> patterns = new LinkedHashSet<>(defaults);
        patterns.addAll(splitLines(value));
        return List.copyOf(patterns);
    }

    private String trimToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
