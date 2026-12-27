"""Native sealed Relay owner with independently retained work admission."""

import durable_boundary as durable
import sealed_boundary as sealed
import work_anchor as anchor


class AnchoredOwner(sealed.SealedOwner):
    """Trusted fixture host. Relay receives only the inherited ref callback."""

    _MODE = durable.Mode.ANCHORED_SEALED

    @classmethod
    def create(cls, config, *, anchor_config,
               attempt_limit=sealed.MAX_ATTEMPTS):
        if (
            cls is not AnchoredOwner
            or type(config) is not durable.Config
            or config.mode is not durable.Mode.ANCHORED_SEALED
            or type(anchor_config) is not anchor.AnchorConfig
            or type(config.anchor_config) is not anchor.AnchorConfig
            or type(config.namespace) is not str
            or type(config.generation) is not str
            or config.namespace != anchor_config.namespace
            or config.generation != anchor_config.generation
            or anchor_config.audience != anchor.AUDIENCE
            or sealed.RECIPIENT != anchor.RECIPIENT
        ):
            raise ValueError("incorrect anchored owner configuration")

        anchor.verify(anchor_config)
        if config.anchor_config != anchor_config:
            raise ValueError("anchor pin mismatch")

        self = super()._create(config, attempt_limit=attempt_limit)
        self._anchor_config = config.anchor_config
        return self

    def _dispatch(self, receipt, grant, host):
        """Called only by the shared writer under the sealed host lock."""
        owner = self._owner
        owner_config = owner._config
        if (
            self._cipher is None
            or owner_config.mode is not self._MODE
            or self._anchor_config is not owner_config.anchor_config
            or sealed.RECIPIENT != anchor.RECIPIENT
            or not self._known(grant, host)
        ):
            return False

        # The original admission transaction has already committed.
        # Hold a new owner writer across the final check and dispatch.
        with owner._locked() as db:
            decided = False
            try:
                config = self._anchor_config
                host = grant._permit.approval
                binding = host.binding
                durable._check_mode_schema(
                    db, owner_config.mode, owner._read_epoch(db)
                )
                durable._check_pin(db, owner_config)
                self._check_counter(db, self._epoch, self._highwater)
                if (
                    type(receipt) is not durable.Receipt
                    or receipt.namespace != config.namespace
                    or owner_config.namespace != config.namespace
                    or owner_config.generation != config.generation
                    or receipt.work_id != host.work_id
                    or receipt.token_id != grant._permit.token_id
                    or receipt.call_id != binding.call_id
                    or type(receipt.amount) is not int
                    or receipt.amount != binding.amount
                    or receipt.digest != durable._digest(
                        owner_config, host, binding.amount
                    )
                    or binding.epoch != self._epoch
                    or owner._row(db, host) != (
                        receipt.digest, binding.call_id, receipt.token_id,
                        grant._permit.signed_token, "UNKNOWN",
                    )
                    or owner._store.stored_status(receipt.token_id) != "consumed"
                ):
                    return False

                durable._verify_anchor(
                    owner_config, owner._paths["owner"].parent
                )
                with durable._connect(
                    owner._paths["receiver"], readonly=True
                ) as receiver:
                    durable._check_identity(receiver, owner_config, "receiver")

                allowed = anchor.claim(
                    config,
                    work_id=receipt.work_id,
                    epoch=binding.epoch,
                    binding_digest=receipt.digest,
                    token_id=receipt.token_id,
                    call_id=receipt.call_id,
                    recipient=sealed.RECIPIENT,
                )
                if allowed is False:
                    # Authenticated duplicate. Other fresh work may proceed.
                    decided = True
                    return False
                if allowed is not True:
                    return False

                # One authenticated ALLOW authorizes one physical invocation.
                owner._insert_receipt(receipt)
                decided = True
                return True
            except anchor.AnchorError:
                return False
            finally:
                # Includes lost replies, invalid verdicts and append faults.
                if not decided:
                    self._poison()

