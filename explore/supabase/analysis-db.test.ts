import { assert } from "@std/assert";
import { createAnalysisDb } from "./analysis-db.ts";

// A agenda de qualquer SaaS com marcação de horário impede sobreposição com uma
// restrição de exclusão por gist: `EXCLUDE USING gist (coluna_escalar WITH =,
// periodo WITH &&)`. A coluna escalar costuma ser uuid (o profissional, a sala),
// e uuid só ganha classe de operadores gist com a extensão btree_gist. Sem ela, a
// migration da agenda falha e TUDO que depende de `agendamentos` sai da análise —
// um app de agenda inteiro viraria ponto cego. Este teste falha se btree_gist não
// estiver registrada no Postgres de análise.
Deno.test("Postgres de análise: EXCLUDE USING gist sobre uuid (restrição anti-sobreposição da agenda) aplica", async () => {
  const db = await createAnalysisDb();
  try {
    await db.exec(`
      create table public.agendamentos (
        id uuid primary key default gen_random_uuid(),
        profissional_id uuid not null,
        periodo tstzrange not null,
        exclude using gist (profissional_id with =, periodo with &&)
      );
    `);
    // Controle positivo: a restrição realmente barra a sobreposição que deveria barrar.
    const prof = "11111111-1111-1111-1111-111111111111";
    await db.exec(`insert into public.agendamentos (profissional_id, periodo) values ('${prof}', '[2026-01-01 10:00, 2026-01-01 11:00)');`);
    let rejeitou = false;
    try {
      await db.exec(`insert into public.agendamentos (profissional_id, periodo) values ('${prof}', '[2026-01-01 10:30, 2026-01-01 11:30)');`);
    } catch {
      rejeitou = true;
    }
    assert(rejeitou, "a restrição de exclusão por gist deveria barrar o horário sobreposto do mesmo profissional");
  } finally {
    await db.close();
  }
});
