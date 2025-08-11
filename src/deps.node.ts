// Web Crypto API implementation
// Note: These functions are now async due to Web Crypto API requirements

export async function sha256(payload: string): Promise<Uint8Array> {
    const encoder = new TextEncoder();
    const data = encoder.encode(payload);
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    return new Uint8Array(hashBuffer);
}

export async function hmacSha256(key: string | Uint8Array, msg: string): Promise<Uint8Array> {
    const encoder = new TextEncoder();
    const keyBytes = typeof key === "string" ? encoder.encode(key) : key;
    const msgBytes = encoder.encode(msg);
    
    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        keyBytes,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );
    
    const signature = await crypto.subtle.sign("HMAC", cryptoKey, msgBytes);
    return new Uint8Array(signature);
}

export async function hmacSha256Hex(key: string | Uint8Array, msg: string): Promise<string> {
    const result = await hmacSha256(key, msg);
    return Array.from(result)
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}
