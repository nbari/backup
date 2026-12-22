use crate::storage::s3::mock::{self, Answer, Reply, Request, State};

// The two capability reads name no prefix. Serialize all users of cloud().
pub(crate) static BUCKET: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn answers(
    mut hook: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static,
) {
    mock::cloud().hook(move |request, state| {
        let answer = hook(request, state).unwrap_or_else(|| {
            if request.query.contains_key("object-lock") || request.query.contains_key("versioning")
            {
                Reply::error(403, "AccessDenied").into()
            } else {
                state.answer(request).into()
            }
        });
        Some(match answer {
            Answer::Reply(reply)
                if matches!(request.method.as_str(), "PUT" | "HEAD" | "GET")
                    || (request.method == "POST" && request.query.contains_key("uploadId")) =>
            {
                reply.header("x-amz-version-id", "upload-id").into()
            }
            other => other,
        })
    });
}
