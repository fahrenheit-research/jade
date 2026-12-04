import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { JadeProvider } from "./store";

export default function ConsoleRoot() {
  return (
    <BrowserRouter basename="/app">
      <JadeProvider>
        <App />
      </JadeProvider>
    </BrowserRouter>
  );
}
