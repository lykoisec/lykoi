// SPDX-License-Identifier: AGPL-3.0-or-later
/** Sign in (portal spec 4.1): paste a token once; the API answers with a session cookie. */
import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";

import markOnAmber from "../../../assets/brand/lykoi-mark-light.svg?url";
import { ApiError, signIn, signOut } from "../api/client";
import { canReadAnything, ME_KEY } from "../app/session";
import { Button } from "../components/Button";
import { InlineAlert } from "../components/Feedback";
import { TextField } from "../components/Fields";
import { TechnicalValue } from "../components/TechnicalValue";
import styles from "./SignIn.module.css";

const CREATE_TOKEN =
  'docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec api python -m lykoi.api.admin create-token "my-laptop"';

type Problem = "invalid" | "runner" | "no-read" | "unreachable";

const PROBLEMS: Record<Problem, { title: string; body: string }> = {
  invalid: {
    title: "That token isn't valid",
    body: "It may be mistyped, expired or revoked. Check it, or create a new one on the server.",
  },
  runner: {
    title: "Runner tokens can't sign in",
    body: "This token belongs to a runner and can only fetch its jobs. Sign in with a user token.",
  },
  "no-read": {
    title: "This token can't read anything here",
    body: "It has none of the read scopes the portal needs. Ask an admin for a token with entities:read, incidents:read or sources:read.",
  },
  unreachable: {
    title: "Lykoi didn't answer",
    body: "The API could not be reached. Check that it is running, then try again.",
  },
};

/** Only paths inside the portal, so a crafted link cannot send people elsewhere. */
function safeNext(value: string | null): string {
  return value && value.startsWith("/") && !value.startsWith("//") ? value : "/";
}

export function SignIn() {
  const [token, setToken] = useState("");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [working, setWorking] = useState(false);
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const queries = useQueryClient();

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setWorking(true);
    setProblem(null);
    try {
      const me = await signIn(token.trim());
      if (!canReadAnything(me)) {
        await signOut();
        setProblem("no-read");
        return;
      }
      setToken(""); // the page never keeps the token
      queries.setQueryData(ME_KEY, me);
      await navigate(safeNext(params.get("next")), { replace: true });
    } catch (error) {
      if (error instanceof ApiError && error.status === 403 && error.message.includes("Runner")) {
        setProblem("runner");
      } else if (error instanceof ApiError && (error.status === 401 || error.status === 422)) {
        setProblem("invalid");
      } else {
        setProblem("unreachable");
      }
    } finally {
      setWorking(false);
    }
  };

  const shown = problem ? PROBLEMS[problem] : null;
  return (
    <div className={styles.page}>
      <header className={styles.top}>
        <Link to="/sign-in" className={styles.brand}>
          <img src={markOnAmber} alt="" width={28} height={28} />
          <span>lykoi</span>
        </Link>
        <span aria-hidden className={styles.slash}>
          /
        </span>
        <span>Sign in</span>
      </header>
      <main className={styles.main}>
        <h1>Sign in to Lykoi</h1>
        <p className={styles.lead}>
          Paste an API token. The portal uses the same tokens and permissions as the API, the CLI
          and the MCP server.
        </p>
        <form className={styles.card} onSubmit={(event) => void submit(event)}>
          {shown && <InlineAlert title={shown.title}>{shown.body}</InlineAlert>}
          <TextField
            label="API token"
            type="password"
            mono
            value={token}
            onChange={setToken}
            isRequired
            autoComplete="off"
            help="Lykoi swaps it for a secure cookie in this browser. The page never keeps the token."
          />
          <Button type="submit" variant="primary" isWorking={working} workingLabel="Signing in">
            Sign in
          </Button>
        </form>
        <section className={styles.help} aria-labelledby="no-token">
          <h2 id="no-token">No token yet?</h2>
          <p>
            Create the first one on the server where Lykoi runs. It gets every user scope and is
            shown once, so keep it in your password manager.
          </p>
          <div className={styles.command}>
            <TechnicalValue value={CREATE_TOKEN} max={60} />
          </div>
        </section>
      </main>
    </div>
  );
}
