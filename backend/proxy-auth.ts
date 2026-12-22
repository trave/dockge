import { isIP } from "net";
import { IncomingHttpHeaders } from "http";

/**
 * Sign-in by an authenticating reverse proxy in front of Dockge.
 *
 * The proxy signs the person in and passes their name in a header. Dockge believes that header only on a
 * connection that comes from one of the proxy's addresses, so nothing else may reach Dockge's port. With
 * this on, Dockge's own sign-in is off: no password login, no setup page, no password change and no
 * "disable auth". Dockge has a single account, so whoever the proxy lets in uses it; the proxy decides who
 * that may be.
 *
 *   DOCKGE_PROXY_AUTH_HEADER     the header with the user name, e.g. Remote-User
 *   DOCKGE_PROXY_AUTH_ADDRESSES  the proxy's addresses, comma-separated IPs
 *
 * Both or neither: one without the other is refused at start.
 */
export interface ProxyAuth {
    header : string;
    addresses : ReadonlySet<string>;
}

const USERNAME = /^[A-Za-z0-9._@-]{1,64}$/;

function plainAddress(address : string) : string {
    return address.replace(/^::ffff:/, "");
}

export function readProxyAuth(env : NodeJS.ProcessEnv = process.env) : ProxyAuth | undefined {
    const header = (env.DOCKGE_PROXY_AUTH_HEADER ?? "").trim().toLowerCase();
    const addresses = (env.DOCKGE_PROXY_AUTH_ADDRESSES ?? "")
        .split(",")
        .map((a) => a.trim())
        .filter((a) => a !== "");

    if (header === "" && addresses.length === 0) {
        return undefined;
    }
    if (header === "" || addresses.length === 0) {
        throw new Error("DOCKGE_PROXY_AUTH_HEADER and DOCKGE_PROXY_AUTH_ADDRESSES must be set together");
    }
    for (const address of addresses) {
        if (isIP(address) === 0) {
            throw new Error(`DOCKGE_PROXY_AUTH_ADDRESSES: not an IP address: ${address}`);
        }
    }
    return {
        header,
        addresses: new Set(addresses.map(plainAddress)),
    };
}

/**
 * The user the proxy signed in, or undefined when the connection is not from the proxy or carries no
 * valid name.
 */
export function proxyUsername(auth : ProxyAuth, remoteAddress : string | undefined, headers : IncomingHttpHeaders) : string | undefined {
    if (remoteAddress === undefined || !auth.addresses.has(plainAddress(remoteAddress))) {
        return undefined;
    }
    const value = headers[auth.header];
    if (typeof value !== "string") {
        return undefined;
    }
    const name = value.trim();
    return USERNAME.test(name) ? name : undefined;
}
