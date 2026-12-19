#include <fenc/fenc.hpp>

int main() {
    const auto msg = fenc::error_message(fenc::Error::Ok);
    const auto ver = fenc::version::kNumber;
    return (msg.empty() || ver == 0U) ? 1 : 0;
}
