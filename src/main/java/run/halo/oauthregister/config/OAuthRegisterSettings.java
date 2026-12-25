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

    /** 授权端点（可选完整 URL 或以 / 开头的路径）；留空 = 自动发现（开启时）或 {authServerUrl}/oauth/authorize。 */
    private String authorizeUrl = "";

    /** 令牌端点；留空 = 自动发现（开启时）或 {authServerUrl}/oauth/token。 */
    private String tokenUrl = "";

    /** 用户信息端点；留空 = 自动发现（开启时）或 {authServerUrl}/oauth/userinfo。 */
    private String userinfoUrl = "";

    /** 是否开启 OIDC Discovery（未显式填写端点时请求 {authServerUrl}/.well-known/openid-configuration）。 */
    private Boolean autoDiscovery = false;

    /** 授权范围 scope，默认 read（兼容 NM Account）；标准 OIDC 常填 openid profile。 */
    private String scope = "read";

    /** client_secret 传递方式：client_secret_post（默认）或 client_secret_basic。 */
    private String tokenAuthMethod = "client_secret_post";

    /** 用户唯一 ID 字段（逗号分隔回退，支持 a.b 点路径），默认 id,sub。 */
    private String userIdField = "id,sub";

    /** 用户名字段（逗号分隔回退），默认 username,preferred_username,login,email。 */
    private String usernameField = "username,preferred_username,login,email";

    /** 姓名/显示名字段（逗号分隔回退，可留空表示不取），默认 real_name,name,nickname。 */
    private String realNameField = "real_name,name,nickname";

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
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        return url;
    }

    public boolean isAutoDiscoverySafely() {
        return Boolean.TRUE.equals(autoDiscovery);
    }

    public String getScopeSafely() {
        String value = trimToNull(scope);
        return value == null ? "read" : value;
    }

    /** 是否使用 HTTP Basic 传递 client_secret（RFC 6749 client_secret_basic）。 */
    public boolean isTokenAuthBasic() {
        return "client_secret_basic".equalsIgnoreCase(trimToNull(tokenAuthMethod));
    }

    public List<String> getUserIdFieldChain() {
        return fieldChain(userIdField, List.of("id", "sub"));
    }

    public List<String> getUsernameFieldChain() {
        return fieldChain(usernameField, List.of("username", "preferred_username", "login", "email"));
    }

    public List<String> getRealNameFieldChain() {
        // 允许显式留空字符串 "" 表示不取姓名（与 null 区分：未设置时用默认值）
        if (realNameField != null && realNameField.trim().isEmpty()) {
            return List.of();
        }
        return fieldChain(realNameField, List.of("real_name", "name", "nickname"));
    }

    private List<String> fieldChain(String configured, List<String> defaults) {
        if (configured == null) {
            return defaults;
        }
        List<String> list = Arrays.stream(configured.split(","))
            .map(String::trim)
            .filter(s -> !s.isBlank())
            .distinct()
            .toList();
        return list.isEmpty() ? defaults : list;
    }

    /**
     * 解析端点地址：支持完整 http(s):// URL、相对路径（/oauth/authorize 等），
     * 未填写时回退到给定的默认相对路径。
     */
    public String resolveEndpoint(String configured, String defaultPath) {
        String server = getAuthServerUrlSafely();
        String path = trimToNull(configured);
        if (path == null) {
            path = defaultPath;
        }
        if (path.startsWith("http://") || path.startsWith("https://")) {
            return path;
        }
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        return (server == null ? "" : server) + path;
    }

    public String getAuthorizeUrlOrDefault() {
        return resolveEndpoint(authorizeUrl, "/oauth/authorize");
    }

    public String getTokenUrlOrDefault() {
        return resolveEndpoint(tokenUrl, "/oauth/token");
    }

    public String getUserinfoUrlOrDefault() {
        return resolveEndpoint(userinfoUrl, "/oauth/userinfo");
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
