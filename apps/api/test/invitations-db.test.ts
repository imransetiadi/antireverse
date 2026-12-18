import { createHash } from "node:crypto";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type Db, openDb, type Queryable } from "../src/db/db.ts";

// Slice 24c1, step A: migration 0052. Roles Admin and Viewer, and invitations: a tenant table plus two definer
// functions through which an invitee, who is in no tenant yet, finds and answers the invitations to their own address.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = new Date("2026-12-18T08:00:00.000Z");
const at = (seconds: number): Date => new Date(T0.getTime() + seconds * 1_000);

describe("roles and invitations (migration 0052)", () => {
  let db: Db;
  let orgA: string;
  let orgB: string;
  let ownerId: string;
  let inviteeId: string;
  let strangerId: string;

  let codes = 0;
  // Users come into being the way they do in production: by the first right sign-in code for an address.
  const addUser = async (q: Queryable, email: string): Promise<string> => {
    const code = String(100_000 + codes++);
    const hash = createHash("sha256").update(`${email}/${code}`).digest("hex");
    await q.query("SELECT auth_code_issue($1, $2, $3, 600, 5, 1000, '203.0.113.0/24', 1000, 1000)", [
      email,
      hash,
      at(0),
    ]);
    const { rows } = await q.query<{ user_id: string }>("SELECT * FROM auth_code_consume($1, $2, $3, 5, $4)", [
      email,
      hash,
      at(1),
      newId("usr"),
    ]);
    return rows[0]?.user_id ?? "";
  };
  const invite = (org: string, email: string, role: string, expires = 7 * 86_400): Promise<string> => {
    const id = newId("inv");
    return db
      .tx({ organizationId: org }, (q) =>
        q.query(
          "INSERT INTO invitations (id, organization_id, email, role, invited_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
          [id, org, email, role, ownerId, at(1), at(1 + expires)],
        ),
      )
      .then(() => id);
  };
  const respond = (id: string, user: string, accept: boolean, org: string, now: Date) =>
    db.tx({ organizationId: org }, (q) =>
      q
        .query<{ organization_id: string; role: string }>("SELECT * FROM auth_invitation_respond($1, $2, $3, $4)", [
          id,
          user,
          accept,
          now,
        ])
        .then(({ rows }) => rows[0]),
    );

  beforeAll(async () => {
    db = await openDb();
    orgA = newId("org");
    orgB = newId("org");
    for (const [id, name] of [
      [orgA, "Organization A"],
      [orgB, "Organization B"],
    ] as const) {
      await db.tx({ organizationId: id }, (q) =>
        q.query("INSERT INTO organizations (id, name) VALUES ($1, $2)", [id, name]),
      );
    }
    await db.tx("none", async (q) => {
      ownerId = await addUser(q, "owner@example.com");
      inviteeId = await addUser(q, "invitee@example.com");
      strangerId = await addUser(q, "stranger@example.com");
    });
  });

  afterAll(async () => {
    await db.close();
  });

  it("allows the roles owner, admin and viewer in memberships, and no other", async () => {
    for (const role of ["owner", "admin", "viewer"]) {
      const user = await db.tx("none", (q) => addUser(q, `${role}-role@example.com`));
      await db.tx({ organizationId: orgB }, (q) =>
        q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, $3, $4)", [
          orgB,
          user,
          role,
          at(2),
        ]),
      );
    }
    const user = await db.tx("none", (q) => addUser(q, "root-role@example.com"));
    await expect(
      db.tx({ organizationId: orgB }, (q) =>
        q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'root', $3)", [
          orgB,
          user,
          at(2),
        ]),
      ),
    ).rejects.toThrow(/check constraint/);
  });

  it("lets the request role change a role and remove a member of its own Organization only", async () => {
    await db.tx({ organizationId: orgA }, (q) =>
      q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'owner', $3)", [
        orgA,
        ownerId,
        at(2),
      ]),
    );
    const update = (scope: string) =>
      db.tx({ organizationId: scope }, (q) =>
        q
          .query("UPDATE memberships SET role = 'admin' WHERE user_id = $1 AND organization_id = $2", [ownerId, orgA])
          .then(({ rows }) => rows),
      );
    await update(orgA);
    const role = () =>
      db.tx({ organizationId: orgA }, (q) =>
        q
          .query<{ role: string }>("SELECT role FROM memberships WHERE user_id = $1", [ownerId])
          .then(({ rows }) => rows[0]?.role),
      );
    expect(await role()).toBe("admin");
    // Another Organization's transaction changes nothing of Organization A's.
    await db.tx({ organizationId: orgB }, (q) =>
      q.query("UPDATE memberships SET role = 'viewer' WHERE organization_id = $1", [orgA]),
    );
    expect(await role()).toBe("admin");
    await db.tx({ organizationId: orgB }, (q) =>
      q.query("DELETE FROM memberships WHERE organization_id = $1", [orgA]),
    );
    expect(await role()).toBe("admin");
    await db.tx({ organizationId: orgA }, (q) =>
      q.query("UPDATE memberships SET role = 'owner' WHERE user_id = $1", [ownerId]),
    );
  });

  describe("invitations", () => {
    it("are seen by their own Organization only", async () => {
      await invite(orgA, "someone@example.com", "viewer");
      const seen = (scope: Parameters<Db["tx"]>[0]) =>
        db.tx(scope, (q) => q.query("SELECT id FROM invitations").then(({ rows }) => rows.length));
      expect(await seen({ organizationId: orgA })).toBe(1);
      expect(await seen({ organizationId: orgB })).toBe(0);
      expect(await seen("none")).toBe(0);
    });

    it("refuses the role owner, a second invitation of one address, and another Organization's row", async () => {
      await expect(invite(orgA, "owner-invite@example.com", "owner")).rejects.toThrow(/check constraint/);
      await invite(orgA, "twice@example.com", "viewer");
      await expect(invite(orgA, "twice@example.com", "admin")).rejects.toThrow(/duplicate key|unique/);
      await expect(
        db.tx({ organizationId: orgB }, (q) =>
          q.query(
            "INSERT INTO invitations (id, organization_id, email, role, invited_by, created_at, expires_at) VALUES ($1, $2, 'x@example.com', 'viewer', $3, $4, $5)",
            [newId("inv"), orgA, ownerId, at(1), at(100)],
          ),
        ),
      ).rejects.toThrow(/row-level security/);
    });

    it("are listed to the user whose address they name, across Organizations, while unexpired", async () => {
      const first = await invite(orgA, "invitee@example.com", "viewer");
      const second = await invite(orgB, "invitee@example.com", "admin", 100);
      const list = (user: string, now: Date) =>
        db.tx("none", (q) =>
          q
            .query<{ id: string; organization_id: string; name: string; role: string }>(
              "SELECT id, organization_id, name, role FROM auth_user_invitations($1, $2)",
              [user, now],
            )
            .then(({ rows }) => rows),
        );
      const both = await list(inviteeId, at(10));
      expect(both).toHaveLength(2);
      expect(both).toEqual(
        expect.arrayContaining([
          { id: first, organization_id: orgA, name: "Organization A", role: "viewer" },
          { id: second, organization_id: orgB, name: "Organization B", role: "admin" },
        ]),
      );
      // After the second one's 100 seconds only the first is left.
      expect((await list(inviteeId, at(200))).map((row) => row.id)).toEqual([first]);
      // Another user sees none of them.
      expect(await list(strangerId, at(10))).toEqual([]);
    });

    it("are accepted by the invited address only: the membership is made and the invitation removed", async () => {
      const id = await invite(orgB, "accept@example.com", "admin");
      const accepter = await db.tx("none", (q) => addUser(q, "accept@example.com"));
      // Another user cannot answer it, and it stays.
      expect(await respond(id, strangerId, true, orgB, at(5))).toBeUndefined();
      expect(await respond(id, accepter, true, orgA, at(5))).toBeUndefined();
      expect(await respond(id, accepter, true, orgB, at(5))).toEqual({ organization_id: orgB, role: "admin" });
      const member = await db.tx({ organizationId: orgB }, (q) =>
        q
          .query<{ role: string }>("SELECT role FROM memberships WHERE user_id = $1", [accepter])
          .then(({ rows }) => rows[0]?.role),
      );
      expect(member).toBe("admin");
      // Once.
      expect(await respond(id, accepter, true, orgB, at(6))).toBeUndefined();
    });

    it("are declined without a membership, and expired ones cannot be answered", async () => {
      const decliner = await db.tx("none", (q) => addUser(q, "decline@example.com"));
      const id = await invite(orgB, "decline@example.com", "viewer");
      expect(await respond(id, decliner, false, orgB, at(5))).toEqual({ organization_id: orgB, role: "viewer" });
      const rows = await db.tx({ organizationId: orgB }, (q) =>
        q.query("SELECT 1 FROM memberships WHERE user_id = $1", [decliner]).then((r) => r.rows),
      );
      expect(rows).toEqual([]);
      const late = await db.tx("none", (q) => addUser(q, "late@example.com"));
      const expired = await invite(orgB, "late@example.com", "viewer", 10);
      expect(await respond(expired, late, true, orgB, at(20))).toBeUndefined();
    });

    it("keeps a user already a member a single membership: the invitation is removed, the role is not changed", async () => {
      const existing = await db.tx("none", (q) => addUser(q, "existing@example.com"));
      await db.tx({ organizationId: orgB }, (q) =>
        q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, 'owner', $3)", [
          orgB,
          existing,
          at(2),
        ]),
      );
      const id = await invite(orgB, "existing@example.com", "viewer");
      expect(await respond(id, existing, true, orgB, at(5))).toBeUndefined();
      const role = await db.tx({ organizationId: orgB }, (q) =>
        q
          .query<{ role: string }>("SELECT role FROM memberships WHERE user_id = $1", [existing])
          .then(({ rows }) => rows[0]?.role),
      );
      expect(role).toBe("owner");
      const left = await db.tx({ organizationId: orgB }, (q) =>
        q.query("SELECT 1 FROM invitations WHERE id = $1", [id]).then((r) => r.rows.length),
      );
      expect(left).toBe(0);
    });
  });
});
