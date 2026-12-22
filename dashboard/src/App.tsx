import { useEffect, useState } from "react";
import { useLiveRevision } from "./api";
import { MappingView } from "./MappingView";
import { SessionView } from "./SessionView";
import { SessionsView } from "./SessionsView";

/** The address after "#" selects the view, so views can be linked and reloaded. */
function useRoute() {
  const [route, setRoute] = useState(location.hash.slice(1));
  useEffect(() => {
    const update = () => setRoute(location.hash.slice(1));
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return route;
}

export function App() {
  const route = useRoute();
  const { revision, isLive } = useLiveRevision();
  const sessionId = route.startsWith("/session/") ? decodeURIComponent(route.slice(9)) : undefined;
  const isMapping = route === "/mapping";
  return (
    <>
      <header>
        <strong>Mnemotrap</strong>
        <nav>
          <a href="#/" aria-current={isMapping ? undefined : "page"}>
            Sessions
          </a>
          <a href="#/mapping" aria-current={isMapping ? "page" : undefined}>
            Mapping
          </a>
        </nav>
        <span className="connection" role="status">
          {isLive ? "Live" : "Disconnected, retrying"}
        </span>
      </header>
      <main>
        {isMapping ? (
          <MappingView revision={revision} />
        ) : sessionId ? (
          <SessionView key={sessionId} id={sessionId} revision={revision} />
        ) : (
          <SessionsView revision={revision} />
        )}
      </main>
    </>
  );
}
