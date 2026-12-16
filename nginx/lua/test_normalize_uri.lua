#!/usr/bin/env lua
--
-- test_normalize_uri.lua -- regression tests for normalize_uri_for_rbac
--
-- Tests the URI normalization function used by the RBAC layer in
-- nginx_auth_helpers.lua to agree with nginx's own ngx_http_parse_complex_uri
-- before location matching. Covers these bypass classes:
--
--   percent-encoding, slash-doubling and case variation
--   /../ double-dot traversal
--   /./ single-dot segments, including interleaving with /../
--   raw '#' fragments carrying a traversal tail
--
-- Usage (from nginx/lua/):
--   lua test_normalize_uri.lua
--
-- Requires lua 5.1+ or luajit. Does not require nginx or OpenResty.
--
-- nginx_auth_helpers.lua must export the function for testing by including
-- this line immediately after the normalize_uri_for_rbac function definition:
--
--   _M._normalize_uri_for_rbac = normalize_uri_for_rbac  -- exported for unit testing only

-- ---------------------------------------------------------------------------
-- Stubs: minimum ngx surface needed to load nginx_auth_helpers.lua without
-- nginx/OpenResty present. Only ngx.unescape_uri affects the function under
-- test; the rest are needed to satisfy module-level definitions.
-- ---------------------------------------------------------------------------
ngx = {
    unescape_uri = function(s)
        -- Single-pass percent-decode, matching OpenResty's ngx.unescape_uri.
        return (s:gsub("%%(%x%x)", function(h)
            return string.char(tonumber(h, 16))
        end))
    end,
    re   = { match = function() return nil end, find = function() return nil end },
    log  = function() end,
    req  = { set_header = function() end, clear_header = function() end },
    var  = {},
    header = {},
    status = 200,
    INFO  = 6,
    DEBUG = 8,
    WARN  = 4,
    ERR   = 3,
    HTTP_OK                    = 200,
    HTTP_UNAUTHORIZED          = 401,
    HTTP_FORBIDDEN             = 403,
    HTTP_INTERNAL_SERVER_ERROR = 500,
}

-- Stub cjson.safe (used only for log formatting inside the module).
package.loaded["cjson.safe"] = {
    encode = function(v) return tostring(v) end,
    decode = function(s) return nil, "stub" end,
}

-- ---------------------------------------------------------------------------
-- Load module. Assumes this script lives in the same directory as
-- nginx_auth_helpers.lua. Adjust package.path if running from elsewhere.
-- ---------------------------------------------------------------------------
local script_dir = (debug.getinfo(1, "S").source:match("@?(.*/)" ) or "./")
package.path = script_dir .. "?.lua;" .. package.path

local ok, helpers = pcall(require, "nginx_auth_helpers")
if not ok then
    io.stderr:write("ERROR: could not load nginx_auth_helpers.lua\n")
    io.stderr:write("  " .. tostring(helpers) .. "\n")
    io.stderr:write("Run this script from the nginx/lua/ directory.\n")
    os.exit(1)
end

local normalize = helpers._normalize_uri_for_rbac
if not normalize then
    io.stderr:write("ERROR: _normalize_uri_for_rbac not exported.\n")
    io.stderr:write("Add this line after the function definition in nginx_auth_helpers.lua:\n")
    io.stderr:write("  _M._normalize_uri_for_rbac = normalize_uri_for_rbac\n")
    os.exit(1)
end

-- ---------------------------------------------------------------------------
-- Test runner
-- ---------------------------------------------------------------------------
local pass, fail = 0, 0

local function check(label, input, expected)
    local got = normalize(input)
    if got == expected then
        io.write(string.format("[PASS] %-50s  %s\n", label, input))
        pass = pass + 1
    else
        io.write(string.format("[FAIL] %-50s  %s\n         got  %q\n         want %q\n",
            label, input, got, expected))
        fail = fail + 1
    end
end

-- ---------------------------------------------------------------------------
-- Test cases
--
-- The paths below are arbitrary stand-ins for "a location some role is
-- required for" (/admin, /upload, /foobar/api/...) and "a location anyone
-- may use" (/health, /static/...). Only the normalization is under test.
-- ---------------------------------------------------------------------------

print("=== identity: paths requiring no normalization ===")
check("root",                               "/",                          "/")
check("plain admin path",                   "/admin",                     "/admin")
check("admin with sub-path",                "/admin/users/list",          "/admin/users/list")
check("api path",                           "/foobar/api",                "/foobar/api")
check("trailing slash kept",                "/admin/",                    "/admin/")
check("upload path",                        "/upload/file.bin",           "/upload/file.bin")
check("foobar sessions",                    "/foobar/sessions",           "/foobar/sessions")
check("foobar payload path",                "/foobar/api/sessions/x/payload", "/foobar/api/sessions/x/payload")
check("unrestricted path",                  "/health",                    "/health")
check("unrestricted nested path",           "/static/app.js",             "/static/app.js")

print()
print("=== percent-encoding ===")
check("first char encoded",                 "/%61dmin",                   "/admin")
check("encoded dot-dot",                    "/%2e%2e/admin",              "/admin")
check("encoded single dot",                 "/%2e/admin",                 "/admin")
check("uppercase hex encoding",             "/%41DMIN",                   "/admin")
check("encoded full word",                  "/%66oob%61r/sessions",       "/foobar/sessions")
check("encoded upload",                     "/%75pload/",                 "/upload/")
check("encoded dot-dot slash",              "/%2e%2e%2fadmin",            "/admin")

print()
print("=== repeated slashes ===")
check("double slash prefix",                "//admin",                    "/admin")
check("triple slash prefix",                "///admin",                   "/admin")
check("double slash mid-path",              "/admin//users",              "/admin/users")
check("double slash upload",                "//upload/",                  "/upload/")
check("double slash foobar api",            "//foobar/api",               "/foobar/api")

print()
print("=== case variation ===")
check("all uppercase",                      "/ADMIN",                     "/admin")
check("mixed case",                         "/AdMiN",                     "/admin")
check("uppercase upload",                   "/UPLOAD/",                   "/upload/")
check("uppercase nested",                   "/ADMIN/users",               "/admin/users")
check("uppercase foobar",                   "/FOOBAR/sessions",           "/foobar/sessions")
check("mixed case foobar api",              "/FooBar/API",                "/foobar/api")

print()
print("=== double-dot traversal ===")
check("simple traversal",                   "/x/../admin",                "/admin")
check("two-segment traversal",              "/x/y/../../admin",           "/admin")
check("deep traversal",                     "/a/b/c/../../../admin",      "/admin")
check("leading double-dot",                 "/../admin",                  "/admin")
check("traversal to upload",                "/x/../upload/",              "/upload/")
check("traversal to nested admin",          "/x/../admin/users",          "/admin/users")
check("traversal to foobar api",            "/x/../foobar/api",           "/foobar/api")
check("double-dot mid-path preserved",      "/foobar/x/../sessions",      "/foobar/sessions")

print()
print("=== single-dot segment ===")
check("leading dot to admin",               "/./admin",                   "/admin")
check("leading dot with sub-path",          "/./admin/users/list",        "/admin/users/list")
check("percent-encoded dot",                "/%2e/admin",                 "/admin")
check("dot plus doubled slash",             "/.//admin",                  "/admin")
check("dot to foobar api",                  "/./foobar/api",              "/foobar/api")
check("dot to upload",                      "/./upload/",                 "/upload/")
check("dot to foobar payload",              "/./foobar/api/sessions/abc/payload", "/foobar/api/sessions/abc/payload")
check("dot to foobar sessions.data",        "/./foobar/api/sessions.data",        "/foobar/api/sessions.data")
check("multiple leading dot segments",      "/./././admin",               "/admin")
check("trailing dot",                       "/admin/.",                   "/admin")
check("trailing dot-slash",                 "/admin/./",                  "/admin/")
check("trailing double-dot",                "/admin/x/..",                "/admin")
check("dot in middle of path",              "/admin/./users",             "/admin/users")
check("dot to foobar admin",                "/./foobar/api/admin",        "/foobar/api/admin")
check("dot to foobar cron",                 "/./foobar/api/cron",         "/foobar/api/cron")
check("dot to foobar delete",               "/./foobar/api/delete",       "/foobar/api/delete")
check("dot to foobar upload",               "/./foobar/api/upload",       "/foobar/api/upload")
check("dot to foobar addtags",              "/./foobar/api/sessions/x/addtags", "/foobar/api/sessions/x/addtags")
check("dot to barbaz",                      "/./barbaz",                  "/barbaz")
check("dot to app download-files",          "/./app/download-files/foo",  "/app/download-files/foo")

print()
print("=== interleaved dot and double-dot ===")
check("dot then double-dot",                "/x/./../admin",              "/admin")
check("leading dot then double-dot",        "/./x/../admin",              "/admin")
check("dot-slash then double-dot",          "/x/.//../admin",             "/admin")
check("dot between segments then pop",      "/a/./b/../../admin",         "/admin")
check("double-dot then dot",                "/a/b/./../../admin",         "/admin")
check("complex interleaving",               "/x/.././y/./../admin",       "/admin")
check("dot then double-dot to upload",      "/x/./../upload/",            "/upload/")
check("double leading dot then traversal",  "/./x/.././admin",            "/admin")

print()
print("=== fragments ===")
check("fragment stripped",                  "/admin.php#/../..",          "/admin.php")
check("fragment after path",                "/admin#x",                   "/admin")
check("fragment with traversal tail",       "/foobar#/../../x",           "/foobar")
check("query and fragment",                 "/admin?a=1#/../..",          "/admin")
check("encoded hash stays in path",         "/admin.php%23/x",            "/admin.php#/x")

print()
print("=== combinations of multiple bypass classes ===")
check("percent + case",                     "/%61DMIN",                   "/admin")
check("slash + traversal",                  "//x/../admin",               "/admin")
check("dot + case",                         "/./ADMIN",                   "/admin")
check("dot + percent",                      "/%2e/%61dmin",               "/admin")
check("slash + dot + traversal",            "//./x/../admin",             "/admin")
check("percent dot + case",                 "/%2e/ADMIN",                 "/admin")
check("slash + double-dot + case",          "//X/../ADMIN",               "/admin")
check("all classes combined",               "//%2e%2e/%61DMIN",           "/admin")

print()
print("=== should not over-block: unrestricted paths remain accessible ===")
check("root",                               "/",                          "/")
check("plain unrestricted",                 "/health",                    "/health")
check("dot on unrestricted",                "/./health",                  "/health")
check("double-dot on unrestricted",         "/x/../health",               "/health")
check("case on unrestricted",               "/HEALTH",                    "/health")
check("interleaved on unrestricted",        "/./x/../health",             "/health")

-- ---------------------------------------------------------------------------
-- Patterns are matched against the lowercased URI, so a pattern containing
-- uppercase letters can never match. init() warns about these; make sure the
-- detector doesn't trip on regex escapes like \S or \W.
-- ---------------------------------------------------------------------------
local has_upper = helpers._pattern_has_uppercase
if has_upper then
    print()
    print("=== uppercase pattern detection ===")
    local function check_upper(label, pattern, expected)
        local got = has_upper(pattern)
        if got == expected then
            io.write(string.format("[PASS] %-50s  %s\n", label, pattern))
            pass = pass + 1
        else
            io.write(string.format("[FAIL] %-50s  %s\n         got  %s\n         want %s\n",
                label, pattern, tostring(got), tostring(expected)))
            fail = fail + 1
        end
    end
    check_upper("lowercase pattern",                "^/foobar/(api/)?admin",       false)
    check_upper("lowercase with escapes",           "^/foobar/\\S+/\\W?admin",     false)
    check_upper("uppercase literal",                "^/FooBar/admin",              true)
    check_upper("uppercase after escape",           "^/\\d+/Admin",                true)
end

print()
print("==============================")
print(string.format("PASSED: %d", pass))
print(string.format("FAILED: %d", fail))
print("==============================")
os.exit(fail > 0 and 1 or 0)
