//! Wizard steps of the join and their stop messages.

use crate::command::{client_command, shell_quote_arg};
use crate::home::{Enrolment, Home};
use crate::host;
use crate::host::Interrupted;
use crate::json_out;
use crate::ui;
use anyhow::Result;
use std::cell::Cell;
use std::future::Future;
use std::process::ExitCode;

tokio::task_local! {
    static WIZARD_STEP: Cell<u8>;
    pub(crate) static WIZARD_APPROVAL_WAIT: Cell<bool>;
}

pub(crate) fn wizard_step(step: u8, title: &str) {
    let _ = WIZARD_STEP.try_with(|current| current.set(step));
    if json_out::active() {
        json_out::step_started(step, title);
    } else {
        ui::step(step, 6, title);
    }
}

pub(crate) fn set_wizard_step(step: u8) {
    let _ = WIZARD_STEP.try_with(|current| current.set(step));
}

pub(crate) async fn run_wizard<F>(
    home: &Home,
    invitation: Option<&str>,
    no_wait: bool,
    operation: F,
) -> Result<ExitCode>
where
    F: Future<Output = Result<ExitCode>>,
{
    // The operation lives on the heap, so the scopes below do not copy it in every poll frame of a
    // debug build.
    let operation = Box::pin(operation);
    if !wizard_enabled(no_wait) {
        return operation.await;
    }

    let initial_step = if home.file("enrolment.json").exists() {
        4
    } else {
        1
    };
    WIZARD_STEP
        .scope(Cell::new(initial_step), WIZARD_APPROVAL_WAIT.scope(Cell::new(false), async {
            tokio::select! {
                () = host::interrupted(), if !WIZARD_APPROVAL_WAIT.try_with(Cell::get).unwrap_or(false) => {
                    print_stopped(home, invitation);
                    Err(Interrupted.into())
                },
                result = operation => {
                    if !json_out::active()
                        && !matches!(&result, Ok(code) if *code == ExitCode::SUCCESS)
                        && !result.as_ref().is_err_and(host::is_interrupt)
                    {
                        print_stopped(home, invitation);
                    }
                    result
                },
            }
        }))
        .await
}

fn print_stopped(home: &Home, invitation: Option<&str>) {
    let step = WIZARD_STEP.try_with(Cell::get).unwrap_or(1);
    print_stopped_at(home, invitation, step);
}

fn print_stopped_at(home: &Home, invitation: Option<&str>, step: u8) {
    let command = client_command(&home.0);
    let enrolled = home
        .read_json::<Enrolment>("enrolment.json")
        .ok()
        .flatten()
        .is_some();
    let continuation = if enrolled {
        format!("{command} join")
    } else if let Some(invitation) = invitation {
        format!("{command} join {}", shell_quote_arg(invitation))
    } else {
        format!("{command} join {}", shell_quote_arg("<invitation from IT>"))
    };
    println!("{}", stopped_message(step, &continuation));
}

pub(crate) fn stopped_message(step: u8, continuation: &str) -> String {
    format!("Stopped at [{step}/6]. Continue with: {continuation}")
}

pub(crate) fn wizard_enabled(no_wait: bool) -> bool {
    !no_wait && (json_out::active() || host::interactive())
}

#[cfg(test)]
mod tests;
