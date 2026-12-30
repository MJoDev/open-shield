import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Login } from "./Login";

// The sign-in sits on top of an animated scene that jsdom cannot draw: no
// canvas, no ResizeObserver, no matchMedia. That is the point. Whatever the
// picture does or fails to do, an operator has to be able to get in.

function answer(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(body), { status })),
  );
}

async function signIn() {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Usuario"), "admin");
  await user.type(screen.getByLabelText("Contraseña"), "secreto");
  await user.click(screen.getByRole("button", { name: "Entrar" }));
  return user;
}

describe("Login", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lets the operator in where the scene cannot be drawn", async () => {
    answer(200, { user: "admin", expires_in: 3600 });
    const onSignedIn = vi.fn();
    render(<Login expired={false} onSignedIn={onSignedIn} />);

    await signIn();

    await waitFor(() => expect(onSignedIn).toHaveBeenCalledWith("admin"));
  });

  it("reports a refusal in words and keeps what was typed", async () => {
    answer(401, { error: "credenciales" });
    const onSignedIn = vi.fn();
    render(<Login expired={false} onSignedIn={onSignedIn} />);

    await signIn();

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Usuario o contraseña incorrectos.",
    );
    expect(onSignedIn).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Usuario")).toHaveValue("admin");
    expect(screen.getByRole("button", { name: "Entrar" })).toBeEnabled();
  });

  it("does not call a server failure a wrong password", async () => {
    answer(503, { error: "base de datos no disponible" });
    render(<Login expired={false} onSignedIn={vi.fn()} />);

    await signIn();

    expect(await screen.findByRole("alert")).not.toHaveTextContent(
      "incorrectos",
    );
  });

  it("shows the password only on request", async () => {
    const user = userEvent.setup();
    render(<Login expired={false} onSignedIn={vi.fn()} />);
    const field = screen.getByLabelText("Contraseña");

    expect(field).toHaveAttribute("type", "password");
    await user.click(screen.getByRole("button", { name: "Mostrar contraseña" }));
    expect(field).toHaveAttribute("type", "text");
  });
});
