//! Importing MIB files: list the scalars and tables a MIB defines, and draft sensors for the
//! ones a user picks.
//!
//! Both routes are pure computations on text the caller sends. They store nothing, so they are
//! not audited; the sensors the drafts lead to are created through `POST /api/v1/sensors`,
//! which is. They hang on a device because that is where the sensors will go: whoever may
//! configure the device may use them.
//!
//! The MIB text is untrusted. The reader in `probeward_sensors::mib` bounds the work it does
//! (see `Limits`), the body is capped here, and the work runs off the async threads.

use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::extract::Path;
use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::{StatusCode, header};
use probeward_sensors::mib::draft::{self, RowChoice, Selection};
use probeward_sensors::mib::{self, Catalogue, Limits, MibSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

/// Largest accepted body: the texts the reader allows plus the JSON around them.
pub const MAX_MIB_BODY: usize = 16 * 1024 * 1024;

/// A JSON body with the limit of [`MAX_MIB_BODY`].
pub struct MibJson<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for MibJson<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let json_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json_type {
            return Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "send the body as application/json",
            ));
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!(
                    "the MIB files are larger than {} MiB together",
                    MAX_MIB_BODY / 1024 / 1024
                ),
            )
        })?;
        crate::extract::parse(&bytes).map(MibJson)
    }
}

/// One MIB file. A file may hold several modules.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MibFile {
    /// The file's name, only used in messages.
    #[serde(default)]
    pub name: Option<String>,
    /// The text of the file.
    pub text: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InspectRequest {
    /// The MIB files, vendor modules together with any module they import that is not built in.
    #[serde(default)]
    pub files: Vec<MibFile>,
    /// Built-in standard modules to list objects from, such as `IF-MIB`. The built-in modules
    /// are always available for the files to import from; this only adds their own objects to
    /// the answer. The answer's `builtin_modules` lists the names.
    #[serde(default)]
    pub builtin: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum RowDto {
    /// The arcs after the column OID, such as `3` or `1.4`.
    Index { index: String },
    /// The text of a name column in the wanted row. `name_column` is the name of one of the
    /// table's columns and defaults to the one the catalogue suggests.
    Name {
        name: String,
        #[serde(default)]
        name_column: Option<String>,
    },
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SelectionDto {
    /// A scalar object: becomes an `snmp_custom_oid` sensor.
    Scalar {
        name: String,
        /// Needed only when two modules define the same name.
        #[serde(default)]
        module: Option<String>,
    },
    /// One row of a table: becomes an `snmp_custom_table` sensor with the chosen columns.
    Table {
        /// The table object or its row object.
        table: String,
        #[serde(default)]
        module: Option<String>,
        /// At most 30 column names.
        columns: Vec<String>,
        row: RowDto,
    },
}

impl From<SelectionDto> for Selection {
    fn from(s: SelectionDto) -> Selection {
        match s {
            SelectionDto::Scalar { name, module } => Selection::Scalar { name, module },
            SelectionDto::Table {
                table,
                module,
                columns,
                row,
            } => Selection::Table {
                table,
                module,
                columns,
                row: match row {
                    RowDto::Index { index } => RowChoice::Index { index },
                    RowDto::Name { name, name_column } => RowChoice::Name { name, name_column },
                },
            },
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DraftRequest {
    #[serde(default)]
    pub files: Vec<MibFile>,
    #[serde(default)]
    pub builtin: Vec<String>,
    /// What to make sensors of, at most 200.
    pub selections: Vec<SelectionDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MibProblem {
    /// 0 when it concerns the whole file.
    pub line: u32,
    pub message: String,
}

impl From<&mib::MibError> for MibProblem {
    fn from(e: &mib::MibError) -> Self {
        MibProblem {
            line: e.line,
            message: e.message.clone(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MibModuleDto {
    pub name: String,
    /// True for the standard modules that ship with Probeward.
    pub builtin: bool,
    pub imports: Vec<String>,
    /// Imported modules that are neither built in nor among the files. Objects that depend on
    /// them are left out; add the module to bring them in.
    pub missing_imports: Vec<String>,
    pub scalars: usize,
    pub tables: usize,
    /// Definitions that could not be placed in the tree.
    pub unresolved: Vec<MibProblem>,
    /// Faults the reader skipped over.
    pub diagnostics: Vec<MibProblem>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MibStateDto {
    pub value: i64,
    pub label: String,
    /// `up`, `warning` or `down` when the name suggests a health; absent otherwise.
    pub health: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MibScalarDto {
    pub module: String,
    pub name: String,
    /// The instance to read, ending in `.0`.
    pub oid: String,
    /// `gauge`, `counter`, `integer`, `state`, `time_ticks`, `text`, `object_id`, `address`,
    /// `bits` or `other`.
    pub class: String,
    pub description: String,
    pub unit: Option<String>,
    /// Multiply the raw value by this to get `unit`.
    pub scale: f64,
    pub states: Vec<MibStateDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MibColumnDto {
    pub name: String,
    /// The column object, without the row index.
    pub oid: String,
    pub class: String,
    pub description: String,
    pub unit: Option<String>,
    pub scale: f64,
    pub states: Vec<MibStateDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MibTableDto {
    pub module: String,
    pub name: String,
    /// The row object, which names the columns' parent.
    pub row: String,
    pub oid: String,
    pub description: String,
    /// The objects a row is indexed by.
    pub index: Vec<String>,
    pub columns: Vec<MibColumnDto>,
    /// A text column that names the rows, when there is an obvious one.
    pub name_column: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CatalogueDto {
    pub modules: Vec<MibModuleDto>,
    pub scalars: Vec<MibScalarDto>,
    pub tables: Vec<MibTableDto>,
    /// True when the lists were cut to keep the answer small.
    pub truncated: bool,
    /// The names of the built-in standard modules.
    pub builtin_modules: Vec<String>,
}

fn name_of<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

fn states(s: &[mib::StateName]) -> Vec<MibStateDto> {
    s.iter()
        .map(|x| MibStateDto {
            value: x.value,
            label: x.label.clone(),
            health: x.health.as_ref().map(name_of),
        })
        .collect()
}

impl From<&Catalogue> for CatalogueDto {
    fn from(c: &Catalogue) -> Self {
        CatalogueDto {
            modules: c
                .modules
                .iter()
                .map(|m| MibModuleDto {
                    name: m.name.clone(),
                    builtin: m.builtin,
                    imports: m.imports.clone(),
                    missing_imports: m.missing_imports.clone(),
                    scalars: m.scalars,
                    tables: m.tables,
                    unresolved: m.unresolved.iter().map(Into::into).collect(),
                    diagnostics: m.diagnostics.iter().map(Into::into).collect(),
                })
                .collect(),
            scalars: c
                .scalars
                .iter()
                .map(|s| MibScalarDto {
                    module: s.module.clone(),
                    name: s.name.clone(),
                    oid: s.oid.clone(),
                    class: name_of(&s.class),
                    description: s.description.clone(),
                    unit: s.unit.clone(),
                    scale: s.scale,
                    states: states(&s.states),
                })
                .collect(),
            tables: c
                .tables
                .iter()
                .map(|t| MibTableDto {
                    module: t.module.clone(),
                    name: t.name.clone(),
                    row: t.row.clone(),
                    oid: t.oid.clone(),
                    description: t.description.clone(),
                    index: t.index.clone(),
                    columns: t
                        .columns
                        .iter()
                        .map(|c| MibColumnDto {
                            name: c.name.clone(),
                            oid: c.oid.clone(),
                            class: name_of(&c.class),
                            description: c.description.clone(),
                            unit: c.unit.clone(),
                            scale: c.scale,
                            states: states(&c.states),
                        })
                        .collect(),
                    name_column: t.name_column.clone(),
                })
                .collect(),
            truncated: c.truncated,
            builtin_modules: MibSet::builtin_names(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DraftDto {
    /// `snmp_custom_oid` or `snmp_custom_table`.
    pub kind: String,
    /// A name for the sensor, which can be changed before it is created.
    pub name: String,
    /// The parameters, valid for `kind`: send them to `POST /api/v1/sensors` as they are.
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub params: Value,
    /// Things worth knowing before creating it, such as that an object is a counter.
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DraftErrorDto {
    /// The position of the selection in the request.
    pub index: usize,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DraftsDto {
    pub drafts: Vec<DraftDto>,
    /// Selections that gave no sensor, with the reason. The others are in `drafts`.
    pub errors: Vec<DraftErrorDto>,
}

const MAX_SELECTIONS: usize = 200;

/// Read the files and build the catalogue. Runs off the async threads: reading a few
/// megabytes is real work.
async fn read_files(files: Vec<MibFile>, builtin: Vec<String>) -> ApiResult<Catalogue> {
    tokio::task::spawn_blocking(move || {
        let mut set = MibSet::new(Limits::default());
        let mut errors = Vec::new();
        for (i, f) in files.iter().enumerate() {
            if let Err(e) = set.add_text(&f.text) {
                let label = f
                    .name
                    .as_deref()
                    .map(|n| n.chars().take(80).collect::<String>())
                    .filter(|n| !n.is_empty());
                let message = match label {
                    Some(n) => format!("{n}: {e}"),
                    None => e.to_string(),
                };
                errors.push(FieldError::new(format!("files[{i}].text"), message));
            }
        }
        if !errors.is_empty() {
            return Err(ApiError::validation(errors));
        }
        let known = MibSet::builtin_names();
        if let Some(bad) = builtin.iter().find(|b| !known.contains(b)) {
            return Err(ApiError::field(
                "builtin",
                format!("{bad:?} is not a built-in module"),
            ));
        }
        Ok(set.catalogue(&builtin))
    })
    .await
    .map_err(|_| ApiError::internal("the MIB reader stopped unexpectedly"))?
}

fn check_files(files: &[MibFile], builtin: &[String]) -> ApiResult<()> {
    if files.is_empty() && builtin.is_empty() {
        return Err(ApiError::field(
            "files",
            "give at least one MIB file, or name built-in modules to list in `builtin`",
        ));
    }
    Ok(())
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/mib/inspect", tag = "tree", request_body = InspectRequest,
    params(("id" = Uuid, Path, description = "Device id")),
    responses((status = 200, body = CatalogueDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 413, body = ErrorBody)))]
pub async fn inspect(
    Path(_device): Path<Uuid>,
    MibJson(body): MibJson<InspectRequest>,
) -> ApiResult<axum::Json<CatalogueDto>> {
    // The route guard has already checked that the caller may configure the device.
    check_files(&body.files, &body.builtin)?;
    let cat = read_files(body.files, body.builtin).await?;
    Ok(axum::Json((&cat).into()))
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/mib/drafts", tag = "tree", request_body = DraftRequest,
    params(("id" = Uuid, Path, description = "Device id")),
    responses((status = 200, body = DraftsDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody), (status = 413, body = ErrorBody)))]
pub async fn drafts(
    Path(_device): Path<Uuid>,
    MibJson(body): MibJson<DraftRequest>,
) -> ApiResult<axum::Json<DraftsDto>> {
    check_files(&body.files, &body.builtin)?;
    if body.selections.len() > MAX_SELECTIONS {
        return Err(ApiError::field(
            "selections",
            format!("at most {MAX_SELECTIONS} at a time"),
        ));
    }
    let cat = read_files(body.files, body.builtin).await?;
    let selections: Vec<Selection> = body.selections.into_iter().map(Into::into).collect();
    let (made, errors) = draft::drafts(&cat, &selections);
    Ok(axum::Json(DraftsDto {
        drafts: made
            .into_iter()
            .map(|d| DraftDto {
                kind: d.kind,
                name: d.name,
                params: d.params,
                notes: d.notes,
            })
            .collect(),
        errors: errors
            .into_iter()
            .map(|e| DraftErrorDto {
                index: e.index,
                message: e.message,
            })
            .collect(),
    }))
}
