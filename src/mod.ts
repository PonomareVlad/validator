import { hmacSha256, hmacSha256Hex, sha256 } from "./deps.deno.ts";

export type Payload = Record<string, string | number | undefined>;

const payloadKeys = ["id", "hash", "auth_date", "username", "last_name", "photo_url", "first_name"];

export async function checkSignature(token: string, { hash, ...data }: Payload): Promise<boolean> {
  const secretKey = await sha256(token);
  if (!hash) return false;
  return await compareHmac(secretKey, `${hash}`, data);
}

export async function validateWebAppData(token: string, initData: URLSearchParams): Promise<boolean> {
  const secretKey = await hmacSha256("WebAppData", token);
  const { hash, ...data } = Object.fromEntries(initData.entries());
  return await compareHmac(secretKey, hash, data);
}

async function compareHmac(secretKey: string | Uint8Array, hash: string, data: Payload): Promise<boolean> {
  const dataCheckString = Object.keys(data)
    // only the keys we care about and not undefined
    .filter((k) => payloadKeys.includes(k) && typeof data[k] !== "undefined")
    .sort()
    .map((k) => `${k}=${data[k]}`)
    .join("\n");

  return hash === await hmacSha256Hex(secretKey, dataCheckString);
}
