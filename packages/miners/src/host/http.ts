export const param = (req: any, name: string): string =>
  new URL(req.url, "http://localhost").searchParams.get(name)?.trim() ?? "";

export function reply(res: any, status: number, body: unknown) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify(body));
}
