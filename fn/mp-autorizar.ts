// Función "mp-autorizar" (Supabase Edge Function, SIN "Verify JWT": Mercado Pago vuelve acá sin sesión).
// POST {soc} con la sesión de la app (solo usuarios_app) -> devuelve el link de autorización de Mercado Pago para esa sociedad.
// GET ?code&state (vuelta de Mercado Pago) -> cambia el código por el permiso y lo guarda en mp_tokens (que la app no puede leer).
// Secretos de la función: MP_CLIENT_ID y MP_CLIENT_SECRET (aplicación de Martoglio en Mercado Pago Developers).
// En la aplicación de MP, la URL de redireccionamiento tiene que ser exactamente la de esta función.
import { createClient } from "npm:@supabase/supabase-js@2";

const URL_FN = Deno.env.get("SUPABASE_URL")! + "/functions/v1/mp-autorizar";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { ...cors, "Content-Type": "application/json" } });
const pagina = (titulo: string, texto: string, ok: boolean) => new Response(
  `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${titulo}</title><body style="font:16px system-ui;background:#07131d;color:#e6f1f8;padding:40px 22px;max-width:520px">
  <h1 style="font-size:22px;color:${ok ? "#3ec7f4" : "#ff6b81"}">${titulo}</h1><p>${texto}</p>
  <p style="color:#8aa3b5">Ya podés cerrar esta ventana y volver a la app de Tesorería.</p></body></html>`,
  { status: ok ? 200 : 400, headers: { "Content-Type": "text/html; charset=utf-8" } });
const esc = (s: string) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const adm = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const CID = Deno.env.get("MP_CLIENT_ID") ?? "", SEC = Deno.env.get("MP_CLIENT_SECRET") ?? "";

  if (req.method === "POST") {
    const key = Deno.env.get("SUPABASE_ANON_KEY") ?? "";
    const yo = createClient(Deno.env.get("SUPABASE_URL")!, key, { global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } } });
    const { data: ok } = await yo.rpc("es_usuario_app");
    if (!ok) return json({ error: "Usuario no habilitado" }, 403);
    if (!CID || !SEC) return json({ error: "Faltan MP_CLIENT_ID / MP_CLIENT_SECRET en los secretos de la función" }, 500);
    const { soc } = await req.json().catch(() => ({}));
    const { data: c } = await adm.from("mp_cuentas").select("soc").eq("soc", String(soc ?? "")).maybeSingle();
    if (!c) return json({ error: "Sociedad desconocida" }, 400);
    const state = crypto.randomUUID();
    const { data: u } = await yo.auth.getUser();
    await adm.from("mp_oauth_pedidos").insert({ state, soc: c.soc, email: u?.user?.email ?? null });
    const url = "https://auth.mercadopago.com.ar/authorization?" + new URLSearchParams({
      client_id: CID, response_type: "code", platform_id: "mp", state, redirect_uri: URL_FN }).toString();
    return json({ url });
  }

  if (req.method === "GET") {
    const p = new URL(req.url).searchParams;
    if (p.get("error")) return pagina("No se autorizó", "Mercado Pago devolvió: " + esc(p.get("error_description") ?? p.get("error")!), false);
    const code = p.get("code") ?? "", state = p.get("state") ?? "";
    if (!code || !state) return pagina("Falta información", "Abrí el link de autorización desde la app de Tesorería.", false);
    const { data: ped } = await adm.from("mp_oauth_pedidos").select("soc, creado").eq("state", state).maybeSingle();
    if (!ped || Date.now() - Date.parse(ped.creado) > 60 * 60e3) return pagina("Link vencido", "Pedí un link nuevo desde la app (dura 1 hora).", false);
    const r = await fetch("https://api.mercadopago.com/oauth/token", { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ client_id: CID, client_secret: SEC, grant_type: "authorization_code", code, redirect_uri: URL_FN }) });
    const t = await r.json().catch(() => ({}));
    if (!r.ok || !t.access_token) return pagina("Mercado Pago no aceptó el permiso", esc(t.message ?? t.error ?? String(r.status)) + ". Pedí un link nuevo desde la app.", false);
    const me = await (await fetch("https://api.mercadopago.com/users/me", { headers: { Authorization: "Bearer " + t.access_token } })).json().catch(() => ({}));
    // no confundir cuentas: una misma cuenta de MP no puede quedar para dos sociedades
    const { data: otra } = await adm.from("mp_tokens").select("soc").eq("user_id", me.id ?? -1).neq("soc", ped.soc).maybeSingle();
    if (otra) return pagina("Cuenta equivocada", `La cuenta de Mercado Pago "${esc(me.nickname ?? "")}" ya está autorizada para ${esc(otra.soc)}. Cerrá sesión en Mercado Pago, entrá con la cuenta de ${esc(ped.soc)} y pedí un link nuevo.`, false);
    const vence = new Date(Date.now() + Number(t.expires_in ?? 15552000) * 1000).toISOString();
    const { error } = await adm.from("mp_tokens").upsert({ soc: ped.soc, user_id: me.id ?? t.user_id ?? null, nickname: me.nickname ?? null,
      access_token: t.access_token, refresh_token: t.refresh_token ?? null, vence, autorizado: new Date().toISOString() });
    await adm.from("mp_oauth_pedidos").delete().eq("state", state);
    if (error) return pagina("No se pudo guardar", esc(error.message), false);
    return pagina("Listo", `Mercado Pago de <b>${esc(ped.soc)}</b> quedó autorizado con la cuenta "<b>${esc(me.nickname ?? "")}</b>". Verificá que ese nombre de cuenta sea el de la sociedad. Los saldos aparecen en la app en la próxima actualización.`, true);
  }
  return json({ error: "Método no permitido" }, 405);
});
