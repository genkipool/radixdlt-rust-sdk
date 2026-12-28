//! The help and the errors of the command line in Spanish: `clap` only has them in English.

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, Command, Error};

const TEMPLATE: &str = "{about-with-newline}\nUso: {usage}\n\n{all-args}{after-help}";

const TRUST: &str = "\
Las cuentas cuya firma vale, una cualquiera de ellas, en un fichero JSON:

{ \"network\": 1, \"dapp\": \"account_rdx…\", \"origin\": \"https://…\", \"accounts\": [\"account_rdx…\"] }

El README explica cada valor:
https://github.com/genkipool/radixdlt-rust-sdk/blob/main/crates/sign-cli/README.es.md";

/// What each command does.
fn about(command: &str) -> Option<&'static str> {
    Some(match command {
        "radix-sign" => "Firma ficheros con la Radix Wallet de tu móvil y comprueba esas firmas",
        "pair" => "Enlaza un móvil: muestra el QR que hay que escanear con su Radix Wallet",
        "unpair" => "Quita un móvil enlazado",
        "files" => "Firma ficheros",
        "release" => "Firma los ficheros de una versión de un programa",
        "verify" => "Comprueba una firma y todos los ficheros que cubre",
        "help" => "Muestra esta ayuda, o la de una orden",
        _ => return None,
    })
}

/// The name of an argument's value, and what the argument is for.
fn argument(command: &str, id: &str) -> Option<(&'static str, &'static str)> {
    Some(match (command, id) {
        (_, "help") => ("", "Muestra la ayuda"),
        (_, "version") if command == "radix-sign" => ("", "Muestra la versión del programa"),
        ("pair", "name") => ("NOMBRE", "Un nombre para el móvil; si no se dice, `phone`"),
        ("unpair", "name") => (
            "NOMBRE",
            "El nombre con el que se enlazó; si no se dice, `phone`",
        ),
        ("files", "purpose") => (
            "PARA_QUÉ",
            "Para qué es la firma, por ejemplo `document`. Quien la compruebe tiene que esperar lo mismo",
        ),
        ("release", "product") => ("PROGRAMA", "El programa que se publica, por ejemplo `radixd`"),
        ("release", "version") => ("VERSIÓN", "Su versión, por ejemplo `1.2.3`"),
        ("release", "commit") => ("COMMIT", "El commit de git del que se compiló, completo"),
        ("verify", "purpose") => ("PARA_QUÉ", "Para qué tiene que ser la firma"),
        ("verify", "product") => ("PROGRAMA", "De qué programa tiene que ser la versión"),
        ("verify", "version") => (
            "VERSIÓN",
            "Qué versión tiene que ser, por ejemplo `1.2.3`. Si no se dice, vale cualquiera",
        ),
        ("verify", "trust") => ("FICHERO", "Las cuentas cuya firma vale"),
        ("verify", "signed") => (
            "FIRMA",
            "El fichero con la firma; si no se dice, `signed.json`",
        ),
        (_, "trust") => (
            "FICHERO",
            "Las cuentas cuya firma vale. Tiene que firmar una de ellas",
        ),
        (_, "replace") => (
            "",
            "Sustituye el `signed.json` que ya haya; esa firma se pierde",
        ),
        (_, "phone") => ("NOMBRE", "A qué móvil se le pide, si hay varios enlazados"),
        (_, "files") => (
            "FICHEROS",
            "Los ficheros que se firman, todos en la misma carpeta. La firma se escribe allí, en `signed.json`",
        ),
        _ => return None,
    })
}

/// `command` with its help in Spanish.
pub(crate) fn translate(mut command: Command) -> Command {
    // Once built, it also has what clap adds by itself: `help`, `--help` and `--version`.
    command.build();
    translate_one(command)
}

fn translate_one(mut command: Command) -> Command {
    let name = command.get_name().to_string();
    if let Some(text) = about(&name) {
        command = command.about(text).long_about(match name.as_str() {
            "radix-sign" => format!("{text}.\n\nNo se envía nada al ledger y no hay comisión."),
            _ => text.to_string(),
        });
    }
    let ids: Vec<String> = command.get_arguments().map(|a| a.get_id().to_string()).collect();
    for id in ids {
        if let Some((value, text)) = argument(&name, &id) {
            command = command.mut_arg(&id, |arg| translate_argument(arg, value, text));
        }
    }
    let inner: Vec<String> = command
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .collect();
    for sub in inner {
        command = command.mut_subcommand(sub, translate_one);
    }
    command = command
        .help_template(TEMPLATE)
        .subcommand_help_heading("Órdenes")
        .subcommand_value_name("ORDEN");
    let usage = command.render_usage().to_string();
    let usage = usage
        .trim_start_matches("Usage: ")
        .replace("[OPTIONS]", "[OPCIONES]");
    command.override_usage(usage)
}

fn translate_argument(arg: Arg, value: &'static str, text: &'static str) -> Arg {
    let heading = if arg.is_positional() {
        "Ficheros"
    } else {
        "Opciones"
    };
    // clap's own text says when there is a longer help; `pair` and `unpair` have none.
    let has_more = arg
        .get_help()
        .is_some_and(|help| help.to_string().contains("'--help'"));
    let (text, long) = match arg.get_id().as_str() {
        "trust" => (text, TRUST),
        "help" if has_more => (
            "Muestra la ayuda (con más detalle: `--help`)",
            "Muestra la ayuda (resumida: `-h`)",
        ),
        _ => (text, text),
    };
    let arg = arg
        .help(text)
        .long_help(long)
        .help_heading(heading)
        .hide_default_value(true);
    if value.is_empty() {
        arg
    } else {
        arg.value_name(value)
    }
}

/// `error` in Spanish; nothing when it is not a mistake in what was typed, but the help or the
/// version that was asked for.
pub(crate) fn explain(error: &Error) -> Option<String> {
    let said = |kind| match error.get(kind) {
        Some(ContextValue::String(text)) => text.clone(),
        Some(ContextValue::Strings(texts)) => texts.join(", "),
        _ => String::new(),
    };
    let arg = said(ContextKind::InvalidArg);
    let what = match error.kind() {
        ErrorKind::DisplayHelp
        | ErrorKind::DisplayVersion
        | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => return None,
        ErrorKind::MissingRequiredArgument => format!("falta {arg}"),
        ErrorKind::UnknownArgument if arg.starts_with('-') => format!("no se conoce la opción {arg}"),
        ErrorKind::UnknownArgument => format!("sobra «{arg}»"),
        ErrorKind::TooManyValues => format!("{arg} no lleva ningún valor"),
        ErrorKind::InvalidUtf8 => "hay caracteres que no son UTF-8 válido".to_string(),
        ErrorKind::InvalidSubcommand => {
            format!("no existe la orden «{}»", said(ContextKind::InvalidSubcommand))
        }
        ErrorKind::ArgumentConflict => match said(ContextKind::PriorArg) {
            prior if prior.is_empty() || prior == arg => format!("{arg} solo se puede poner una vez"),
            prior => format!("{arg} no se puede usar con {prior}"),
        },
        ErrorKind::InvalidValue if said(ContextKind::InvalidValue).is_empty() => {
            format!("falta el valor de {arg}")
        }
        _ => "no se entiende lo escrito".to_string(),
    };
    Some(format!(
        "radix-sign: {what}\n\nPara ver la ayuda: radix-sign --help"
    ))
}
