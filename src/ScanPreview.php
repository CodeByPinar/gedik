<?php
declare(strict_types=1);

namespace Yama;

/** Önizleme sonucunu taşır; içe aktarma işlemini geri aldırmak için fırlatılır. */
final class ScanPreview extends \RuntimeException
{
    public function __construct(public readonly array $result)
    {
        parent::__construct('Önizleme');
    }
}
