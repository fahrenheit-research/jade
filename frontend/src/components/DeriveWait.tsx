import { ReactNode } from "react";
import { useJade } from "../store";

/** What a results page shows before the server has worked out risk and inventory: the page's own
 * loading state, or, once the request has failed twice, the reason and a way to try again. */
export function DeriveWait({ loading }: { loading: ReactNode }) {
  const { deriveErr, retryDerive, deriving } = useJade();
  if (!deriveErr) return <>{loading}</>;
  return (
    <div className="page fr">
      <div className="derive-err" role="alert">
        <h2>The results did not load</h2>
        <p>{deriveErr}</p>
        <button className="btn primary" disabled={deriving} onClick={retryDerive}>{deriving ? "Trying again" : "Try again"}</button>
      </div>
    </div>
  );
}
