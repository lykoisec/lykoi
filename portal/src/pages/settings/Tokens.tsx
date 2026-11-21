// SPDX-License-Identifier: AGPL-3.0-or-later
/** Tokens (portal spec 4.14): every person, agent, CI job and runner has its own. */
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";

import { api, unwrap, type Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { LoadError, Loading, LoadMore, NoPermission } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { ConfirmDialog, useToast } from "../../components/Feedback";
import { Time } from "../../components/Time";
import { formatDate } from "../../lib/format";
import { accessOf } from "./scopes";
import { SettingsTabs } from "./SettingsTabs";
import styles from "./Settings.module.css";

type Token = Schemas["TokenOut"];

export function Tokens() {
  const me = useMe().data;
  const [params] = useSearchParams();
  const created = params.get("created");
  const queries = useQueryClient();
  const toast = useToast();
  const [revoking, setRevoking] = useState<Token | null>(null);
  const tokens = useInfiniteQuery({
    queryKey: ["tokens"],
    queryFn: async ({ pageParam }) =>
      unwrap(await api.GET("/v1/tokens", { params: { query: { limit: 50, cursor: pageParam } } })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: hasScope(me, "tokens:admin"),
  });
  const revoke = useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.DELETE("/v1/tokens/{token_id}", { params: { path: { token_id: id } } })),
    onSuccess: () => {
      setRevoking(null);
      void queries.invalidateQueries({ queryKey: ["tokens"] });
      toast({ tone: "success", text: "Token revoked" });
    },
    onError: (error) =>
      toast({ tone: "error", text: `Couldn't revoke the token. ${error.message}` }),
  });

  if (!hasScope(me, "tokens:admin")) {
    return (
      <div className={styles.page}>
        <SettingsTabs />
        <NoPermission what="tokens" scope="tokens:admin" />
      </div>
    );
  }
  const items = tokens.data?.pages.flatMap((page) => page.items) ?? [];
  return (
    <div className={styles.page}>
      <SettingsTabs />
      <h1>Tokens</h1>
      <header className={styles.headerRow}>
        <p className={styles.lead}>
          Everyone and everything that talks to Lykoi uses a token: people in the portal, the CLI,
          agents through MCP, CI jobs and runners. Give each person their own, so the audit log says
          who did what.
        </p>
        <Link to="/settings/tokens/new" className={styles.primaryLink}>
          Create token
        </Link>
      </header>
      {tokens.isPending && <Loading label="Loading tokens" rows={4} />}
      {tokens.isError && (
        <LoadError what="tokens" error={tokens.error} onRetry={() => void tokens.refetch()} />
      )}
      {items.length > 0 && (
        <table className={styles.table}>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Kind</th>
              <th scope="col">Access</th>
              <th scope="col">Last used</th>
              <th scope="col">Expires</th>
              <th scope="col">Status</th>
              <th scope="col">
                <span className="visually-hidden">Action</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {items.map((token) => (
              <tr key={token.id} className={token.id === created ? styles.highlight : undefined}>
                <td>
                  <span className={styles.name}>{token.name}</span>
                  <code className={styles.muted}>{token.prefix}…</code>
                </td>
                <td>{token.kind === "user" ? "User" : "Runner"}</td>
                <td>
                  {token.kind === "runner" ? (
                    <>
                      runner, connector {token.connector}
                      <span className={styles.note}>
                        {"Created at install. It can’t be shown or recreated here."}
                      </span>
                    </>
                  ) : (
                    accessOf(token.scopes)
                  )}
                </td>
                <td>{token.last_used_at ? <Time value={token.last_used_at} /> : "Never"}</td>
                <td>
                  {token.expires_at ? (
                    <time dateTime={token.expires_at} title={token.expires_at}>
                      {formatDate(token.expires_at)}
                    </time>
                  ) : (
                    "Never"
                  )}
                </td>
                <td>
                  {token.revoked_at ? (
                    <span className={styles.muted}>
                      Revoked <Time value={token.revoked_at} lower />
                    </span>
                  ) : (
                    "Active"
                  )}
                </td>
                <td className={styles.action}>
                  {!token.revoked_at && token.id !== me?.token_id && (
                    <Button variant="quiet" onPress={() => setRevoking(token)}>
                      Revoke
                    </Button>
                  )}
                  {token.id === me?.token_id && <span className={styles.muted}>This session</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {items.length > 0 && (
        <LoadMore
          shown={items.length}
          hasMore={Boolean(tokens.hasNextPage)}
          isLoading={tokens.isFetchingNextPage}
          onLoadMore={() => void tokens.fetchNextPage()}
        />
      )}
      <p className={styles.muted}>
        Lykoi keeps only a hash of each token. Lost one? Revoke it and create a new one.
      </p>
      <ConfirmDialog
        isOpen={revoking !== null}
        onOpenChange={(open) => !open && setRevoking(null)}
        title={`Revoke ${revoking?.name ?? "this token"}?`}
        keepLabel="Keep token"
        confirmLabel="Revoke token"
        workingLabel="Revoking"
        isWorking={revoke.isPending}
        onConfirm={() => revoking && revoke.mutate(revoking.id)}
      >
        {revoking?.kind === "runner"
          ? `The ${revoking.connector ?? ""} runner stops at once and its managed sources stop running. Create a new one on the server with python -m lykoi.api.admin rotate-runner-token ${revoking.connector ?? ""}.`
          : `Anything using ${revoking?.name ?? "it"} stops working at once. This cannot be undone.`}
      </ConfirmDialog>
    </div>
  );
}
